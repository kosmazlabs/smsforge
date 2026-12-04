import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";

import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import {
  ContractApiError,
  EXPORT_FORMATS,
  EXPORT_STATUSES,
  INVOICE_STATUSES,
  LEDGER_EVENT_TYPES,
  PAYMENT_STATUSES,
  SETTLEMENT_STATUSES,
  type BillingPackage,
  type ContractClient,
  type ExportFormat,
  type ExportJob,
  type ExportStatus,
  type FinancialReport,
  type FinancialReportCode,
  type Invoice,
  type InvoiceStatus,
  type LedgerTransaction,
  type LedgerEventType,
  type MessageClass,
  type Payment,
  type PaymentStatus,
  type PriceList,
  type Settlement,
  type SettlementDifference,
  type SettlementStatus,
  type TaxRule,
  type WalletBalance,
} from "./contract-client";

type LoadState<T> =
  | { readonly status: "loading" }
  | { readonly status: "permission" }
  | { readonly status: "error"; readonly code: string }
  | { readonly status: "ready"; readonly data: T };

const UUID_INPUT_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
const HASH_INPUT_PATTERN = "(?!0{64})[0-9a-f]{64}";

interface ActionNotice {
  readonly en: string;
  readonly tr: string;
  readonly isError: boolean;
}

function failed(error: unknown): string {
  return error instanceof ContractApiError ? error.code : "service_unavailable";
}

function dateTime(value: string | null | undefined, locale: SupportedLocale): string {
  if (value === undefined || value === null) return "—";
  const parsed = new Date(value);
  return Number.isNaN(parsed.valueOf()) ? "—" : parsed.toLocaleString(locale === "tr" ? "tr-TR" : "en-US");
}

function localDateTime(daysAgo = 0): string {
  return new Date(Date.now() - daysAgo * 86_400_000).toISOString().slice(0, 16);
}

function rfc3339(value: string): string {
  return new Date(value).toISOString();
}

function money(value: number, currency: string, locale: SupportedLocale): string {
  const formatted = value.toLocaleString(locale === "tr" ? "tr-TR" : "en-US");
  return `${formatted} ${currency} (${pickLocale("minor units", "minör birim", locale)})`;
}

function formatPercent(rateBasisPoints: number, locale: SupportedLocale): string {
  const formatted = (rateBasisPoints / 100).toLocaleString(locale === "tr" ? "tr-TR" : "en-US");
  return locale === "tr" ? `%${formatted}` : `${formatted}%`;
}

function StatePanel({ state, detail }: { readonly state: "loading" | "empty" | "error" | "permission"; readonly detail?: string }) {
  const { l } = useLocale();
  const copy = {
    loading: [l("Loading", "Yükleniyor"), l("Fetching authorized server data.", "Yetkili sunucu verisi alınıyor.")],
    empty: [l("No records", "Kayıt yok"), l("No records matched these filters.", "Bu filtrelerle eşleşen kayıt bulunamadı.")],
    error: [l("Unable to load data", "Veri alınamadı"), detail ?? l("The secure API request could not be completed.", "Güvenli API isteği tamamlanamadı.")],
    permission: [l("Access denied", "Erişim kapalı"), detail ?? l("Your session does not include the required permission for this section.", "Bu bölüm için gereken permission oturumda bulunmuyor.")],
  }[state];
  return <div className={`operations-state state-${state}`} role={state === "error" || state === "permission" ? "alert" : "status"} aria-live="polite"><h3>{copy[0]}</h3><p>{copy[1]}</p></div>;
}

function ActionMessage({ message }: { readonly message: ActionNotice | undefined }) {
  const { l } = useLocale();
  if (message === undefined) return null;
  return <p className={`operations-full phase4-action-message ${message.isError ? "is-error" : "is-success"}`} role={message.isError ? "alert" : "status"}>{l(message.en, message.tr)}</p>;
}

function PermissionNote({ allowed, permission }: { readonly allowed: boolean; readonly permission: string }) {
  const { l } = useLocale();
  return <p className="field-help">{allowed
    ? l(`${permission} permission is active.`, `${permission} yetkisi etkin.`)
    : l(`This action is disabled by default without ${permission}.`, `${permission} olmadan bu işlem varsayılan kapalıdır.`)}</p>;
}

function CursorNav({ cursor, next, onFirst, onNext, label }: {
  readonly cursor: string | undefined;
  readonly next: string | undefined;
  readonly onFirst: () => void;
  readonly onNext: (cursor: string) => void;
  readonly label: string;
}) {
  const { l } = useLocale();
  return <nav className="cursor-nav" aria-label={label}>
    <button className="secondary-button" type="button" disabled={cursor === undefined} onClick={onFirst}>{l("First page", "İlk sayfa")}</button>
    <span>{cursor === undefined ? l("First page", "İlk sayfa") : `Cursor …${cursor.slice(-8)}`}</span>
    <button className="secondary-button" type="button" disabled={next === undefined} onClick={() => { if (next !== undefined) onNext(next); }}>{l("Next", "Sonraki")}</button>
  </nav>;
}

function ResourceSection<T>({ id, title, state, empty, children }: {
  readonly id: string;
  readonly title: string;
  readonly state: LoadState<T>;
  readonly empty: (value: T) => boolean;
  readonly children: (value: T) => ReactNode;
}) {
  const { l } = useLocale();
  return <section className="operations-card" aria-labelledby={id}>
    <h2 id={id}>{title}</h2>
    {state.status === "loading" && <StatePanel state="loading" />}
    {state.status === "permission" && <StatePanel state="permission" />}
    {state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
    {state.status === "ready" && empty(state.data) && <StatePanel state="empty" />}
    {state.status === "ready" && !empty(state.data) && children(state.data)}
  </section>;
}

export function WalletWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [wallets, setWallets] = useState<LoadState<readonly WalletBalance[]>>({ status: "loading" });
  const [pricing, setPricing] = useState<LoadState<readonly PriceList[]>>({ status: "loading" });
  const [taxes, setTaxes] = useState<LoadState<readonly TaxRule[]>>({ status: "loading" });
  const [packages, setPackages] = useState<LoadState<readonly BillingPackage[]>>({ status: "loading" });

  useEffect(() => {
    const controller = new AbortController();
    setWallets({ status: "loading" });
    void client.getWallets(controller.signal).then((data) => setWallets({ status: "ready", data }))
      .catch((error: unknown) => { if (!controller.signal.aborted) setWallets({ status: "error", code: failed(error) }); });
    if (client.hasPermission("finance.pricing.read")) {
      setPricing({ status: "loading" }); setPackages({ status: "loading" });
      void client.getCurrentPricing(controller.signal).then((data) => setPricing({ status: "ready", data }))
        .catch((error: unknown) => { if (!controller.signal.aborted) setPricing({ status: "error", code: failed(error) }); });
      void client.listApprovedPackages(controller.signal).then((data) => setPackages({ status: "ready", data }))
        .catch((error: unknown) => { if (!controller.signal.aborted) setPackages({ status: "error", code: failed(error) }); });
    } else {
      setPricing({ status: "permission" }); setPackages({ status: "permission" });
    }
    if (client.hasPermission("finance.taxes.read")) {
      setTaxes({ status: "loading" });
      void client.getCurrentTaxRules(controller.signal).then((data) => setTaxes({ status: "ready", data }))
        .catch((error: unknown) => { if (!controller.signal.aborted) setTaxes({ status: "error", code: failed(error) }); });
    } else setTaxes({ status: "permission" });
    return () => controller.abort();
  }, [client]);

  const states = [wallets, pricing, taxes, packages];
  const partial = states.some((state) => state.status === "ready") && states.some((state) => state.status === "error");
  const numberLocale = locale === "tr" ? "tr-TR" : "en-US";
  return <>
    {partial && <p className="operations-full partial-notice" role="status">{l("Partial results: accessible finance sections are shown; failed sections remain in a safe error state.", "Kısmi sonuç: erişilebilen finans bölümleri gösterildi; başarısız bölüm güvenli hata durumunda kaldı.")}</p>}
    <ResourceSection id="wallet-balances-title" title={l("Wallet balances", "Cüzdan bakiyeleri")} state={wallets} empty={(value) => value.length === 0}>
      {(items) => <dl className="metric-grid phase4-metrics">{items.map((wallet) => <div key={wallet.id}><dt>{wallet.currency}</dt><dd>{money(wallet.available_minor, wallet.currency, locale)}</dd><small>{l("Held", "Bloke")}: {wallet.held_minor.toLocaleString(numberLocale)} · {l("Version", "Sürüm")} {wallet.version}</small></div>)}</dl>}
    </ResourceSection>
    <ResourceSection id="wallet-pricing-title" title={l("Current pricing", "Geçerli fiyatlar")} state={pricing} empty={(value) => value.length === 0}>
      {(items) => <ul className="capability-list">{items.map((item) => <li key={item.id ?? item.price_list_id ?? `${item.name}-${item.version}`}><strong>{item.name}</strong> · {l("version", "sürüm")} {item.version} · {item.currency} · {dateTime(item.effective_from, locale)}</li>)}</ul>}
    </ResourceSection>
    <ResourceSection id="wallet-taxes-title" title={l("Current tax rules", "Geçerli vergi kuralları")} state={taxes} empty={(value) => value.length === 0}>
      {(items) => <ul className="capability-list">{items.map((item) => <li key={item.id}><strong>{item.tax_type}</strong> · {formatPercent(item.rate_basis_points, locale)} · {l("order", "sıra")} {item.calculation_order}</li>)}</ul>}
    </ResourceSection>
    <ResourceSection id="wallet-packages-title" title={l("Approved packages", "Onaylı paketler")} state={packages} empty={(value) => value.length === 0}>
      {(items) => <ul className="capability-list">{items.map((item) => <li key={item.id}><strong>{item.name}</strong> · {money(item.price_minor, item.currency, locale)} · {l("credit", "kredi")} {item.credit_minor.toLocaleString(numberLocale)}</li>)}</ul>}
    </ResourceSection>
  </>;
}

export function LedgerWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawType = searchParams.get("event_type") ?? "";
  const eventType = LEDGER_EVENT_TYPES.includes(rawType as LedgerEventType) ? rawType as LedgerEventType : undefined;
  const cursor = searchParams.get("cursor") ?? undefined;
  const from = searchParams.get("from") ?? undefined;
  const until = searchParams.get("until") ?? undefined;
  const [filterType, setFilterType] = useState(rawType);
  const [filterFrom, setFilterFrom] = useState(from === undefined ? "" : from.slice(0, 16));
  const [filterUntil, setFilterUntil] = useState(until === undefined ? "" : until.slice(0, 16));
  const [state, setState] = useState<LoadState<{ readonly items: readonly LedgerTransaction[]; readonly next?: string }>>({ status: "loading" });

  useEffect(() => {
    const controller = new AbortController(); setState({ status: "loading" });
    void client.listLedgerTransactions({ limit: 50, ...(cursor === undefined ? {} : { cursor }), ...(eventType === undefined ? {} : { event_type: eventType }), ...(from === undefined || until === undefined ? {} : { from, until }) }, controller.signal)
      .then((page) => setState({ status: "ready", data: { items: page.items, ...(page.next_cursor === undefined ? {} : { next: page.next_cursor }) } }))
      .catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: failed(error) }); });
    return () => controller.abort();
  }, [client, cursor, eventType, from, until]);

  function apply(event: FormEvent) {
    event.preventDefault(); const next = new URLSearchParams();
    if (LEDGER_EVENT_TYPES.includes(filterType as LedgerEventType)) next.set("event_type", filterType);
    if (filterFrom !== "" && filterUntil !== "") { next.set("from", rfc3339(filterFrom)); next.set("until", rfc3339(filterUntil)); }
    setSearchParams(next, { replace: true });
  }
  const base = () => ({ ...(eventType === undefined ? {} : { event_type: eventType }), ...(from === undefined ? {} : { from }), ...(until === undefined ? {} : { until }) });
  return <>
    <section className="operations-card operations-full" aria-labelledby="ledger-filter-title"><h2 id="ledger-filter-title">{l("Ledger filters", "Hareket filtreleri")}</h2>
      <form className="filter-grid" onSubmit={apply}>
        <label htmlFor="ledger-event">{l("Event type", "Olay türü")}<select id="ledger-event" value={filterType} onChange={(event) => setFilterType(event.target.value)}><option value="">{l("All", "Tümü")}</option>{LEDGER_EVENT_TYPES.map((value) => <option key={value}>{value}</option>)}</select></label>
        <label htmlFor="ledger-from">{l("From", "Başlangıç")}<input id="ledger-from" type="datetime-local" value={filterFrom} onChange={(event) => setFilterFrom(event.target.value)} /></label>
        <label htmlFor="ledger-until">{l("Until", "Bitiş")}<input id="ledger-until" type="datetime-local" value={filterUntil} onChange={(event) => setFilterUntil(event.target.value)} /></label>
        <button className="secondary-button" type="submit">{l("Apply filters", "Filtreleri uygula")}</button>
      </form>
    </section>
    <section className="operations-card operations-full" aria-labelledby="ledger-results-title"><h2 id="ledger-results-title">{l("Immutable ledger entries", "Değiştirilemez hesap hareketleri")}</h2>
      {state.status === "loading" && <StatePanel state="loading" />}{state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
      {state.status === "ready" && state.data.items.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Ledger entries table", "Hesap hareketleri tablosu")}><table><thead><tr><th scope="col">{l("Reference", "Referans")}</th><th scope="col">{l("Type", "Tür")}</th><th scope="col">{l("Amount", "Tutar")}</th><th scope="col">{l("Recorded", "Kayıt")}</th><th scope="col">{l("Postings", "Borç/alacak satırı")}</th></tr></thead><tbody>{state.data.items.map((item) => <tr key={item.id}><td>{item.business_reference}</td><td><span className="status-pill">{item.event_type}</span></td><td>{money(item.amount_minor, item.currency, locale)}</td><td>{dateTime(item.occurred_at, locale)}</td><td>{item.postings.length}</td></tr>)}</tbody></table></div>}
      <CursorNav label={l("Ledger pages", "Hesap hareketi sayfaları")} cursor={cursor} next={state.status === "ready" ? state.data.next : undefined} onFirst={() => setSearchParams(base(), { replace: true })} onNext={(nextCursor) => setSearchParams({ ...base(), cursor: nextCursor })} />
    </section>
  </>;
}

export function PaymentsWorkspace({ client, admin = false }: { readonly client: ContractClient; readonly admin?: boolean }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawStatus = searchParams.get("status") ?? "";
  const status = PAYMENT_STATUSES.includes(rawStatus as PaymentStatus) ? rawStatus as PaymentStatus : undefined;
  const cursor = searchParams.get("cursor") ?? undefined;
  const [filter, setFilter] = useState(rawStatus);
  const [state, setState] = useState<LoadState<{ readonly items: readonly Payment[]; readonly next?: string }>>({ status: "loading" });
  const [detail, setDetail] = useState<LoadState<Payment> | undefined>();
  const [amount, setAmount] = useState(""); const [currency, setCurrency] = useState("TRY");
  const [paymentToken, setPaymentToken] = useState(""); const [returnToken, setReturnToken] = useState("");
  const [orderReference, setOrderReference] = useState(""); const [reason, setReason] = useState("wallet_top_up");
  const [busy, setBusy] = useState(false); const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = !admin && client.canMutate("finance.payments.manage");

  const load = useCallback((signal?: AbortSignal) => {
    setState({ status: "loading" });
    const input = { limit: 50, ...(cursor === undefined ? {} : { cursor }), ...(status === undefined ? {} : { status }) };
    return (admin ? client.adminListPayments(input, signal) : client.listPayments(input, signal))
      .then((page) => setState({ status: "ready", data: { items: page.items, ...(page.next_cursor === undefined ? {} : { next: page.next_cursor }) } }))
      .catch((error: unknown) => { if (!signal?.aborted) setState({ status: "error", code: failed(error) }); });
  }, [admin, client, cursor, status]);

  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);

  async function start(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setMessage(undefined);
    const oneTimePaymentToken = paymentToken; const oneTimeReturnToken = returnToken;
    setPaymentToken(""); setReturnToken("");
    try {
      const result = await client.startPayment({ amount_minor: Number(amount), currency, payment_method_token: oneTimePaymentToken, return_target_token: oneTimeReturnToken, order_reference: orderReference, reason_code: reason });
      setMessage(result.reconciliation_required
        ? {
            en: `Payment ${result.status}; ambiguous outcome queued for reconciliation.`,
            tr: `Ödeme ${result.status}; belirsiz sonuç mutabakat kuyruğuna alındı.`,
            isError: false,
          }
        : {
            en: `Payment accepted with status ${result.status}.`,
            tr: `Ödeme ${result.status} durumuyla kabul edildi.`,
            isError: false,
          });
      setAmount(""); setOrderReference(""); await load();
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to start payment (${code}).`,
        tr: `Hata: Ödeme başlatılamadı (${code}).`,
        isError: true,
      });
    }
    finally { setBusy(false); }
  }

  async function showDetail(id: string) {
    setDetail({ status: "loading" });
    try { setDetail({ status: "ready", data: await client.getPayment(id) }); }
    catch (error: unknown) { setDetail({ status: "error", code: failed(error) }); }
  }

  function apply(event: FormEvent) {
    event.preventDefault();
    setSearchParams(PAYMENT_STATUSES.includes(filter as PaymentStatus) ? { status: filter } : {}, { replace: true });
  }
  const base = status === undefined ? {} : { status };
  return <>
    {!admin && <section className="operations-card operations-full" aria-labelledby="payment-start-title"><h2 id="payment-start-title">{l("Tokenized 3-D Secure top-up", "Tokenize 3-D Secure bakiye yükleme")}</h2>
      <PermissionNote allowed={canManage} permission="finance.payments.manage" />
      <p className="field-help">{l("Payment and return tokens are sent only in this request; the UI never displays them in responses, logs, or persisted state.", "Ödeme ve dönüş tokenları yalnız bu istekte taşınır; arayüz tokenı yanıt, log veya kalıcı state içinde tekrar göstermez.")}</p>
      <form className="operations-form phase5-form-grid" onSubmit={start}>
        <label htmlFor="payment-amount">{l("Amount (minor units)", "Tutar (minör birim)")}<input id="payment-amount" required type="number" min="1" max="9000000000000000" step="1" value={amount} onChange={(event) => setAmount(event.target.value)} /></label>
        <label htmlFor="payment-currency">{l("Currency", "Para birimi")}<input id="payment-currency" required pattern="[A-Z]{3}" maxLength={3} value={currency} onChange={(event) => setCurrency(event.target.value.toUpperCase())} /></label>
        <label htmlFor="payment-method-token">{l("One-time PSP token", "Tek kullanımlık PSP tokenı")}<input id="payment-method-token" required type="password" minLength={16} maxLength={2048} autoComplete="off" value={paymentToken} onChange={(event) => setPaymentToken(event.target.value)} /></label>
        <label htmlFor="payment-return-token">{l("Server return target token", "Sunucu dönüş hedef tokenı")}<input id="payment-return-token" required type="password" minLength={16} maxLength={1024} autoComplete="off" value={returnToken} onChange={(event) => setReturnToken(event.target.value)} /></label>
        <label htmlFor="payment-order">{l("Order reference", "Sipariş referansı")}<input id="payment-order" required maxLength={200} value={orderReference} onChange={(event) => setOrderReference(event.target.value)} /></label>
        <label htmlFor="payment-reason">{l("Reason code", "Gerekçe kodu")}<input id="payment-reason" required pattern="[a-z][a-z0-9_]{1,62}" value={reason} onChange={(event) => setReason(event.target.value)} /></label>
        <button className="primary-button phase5-form-span" disabled={!canManage || busy}>{busy ? l("Submitting…", "Gönderiliyor…") : l("Start secure payment", "Güvenli ödemeyi başlat")}</button>
      </form>
    </section>}
    <ActionMessage message={message} />
    <section className="operations-card operations-full" aria-labelledby="payment-filter-title"><h2 id="payment-filter-title">{l("Payment filters", "Ödeme filtreleri")}</h2><form className="filter-grid" onSubmit={apply}><label htmlFor="payment-status-filter">{l("Canonical status", "Canonical durum")}<select id="payment-status-filter" value={filter} onChange={(event) => setFilter(event.target.value)}><option value="">{l("All", "Tümü")}</option>{PAYMENT_STATUSES.map((value) => <option key={value}>{value}</option>)}</select></label><button className="secondary-button">{l("Apply filter", "Filtreyi uygula")}</button></form></section>
    <section className="operations-card operations-full" aria-labelledby="payment-results-title"><div className="operations-card-heading"><h2 id="payment-results-title">{l("Token-free payments", "Token içermeyen ödemeler")}</h2><button className="text-button" type="button" onClick={() => void load()}>{l("Refresh", "Yenile")}</button></div>
      {state.status === "loading" && <StatePanel state="loading" />}{state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}{state.status === "ready" && state.data.items.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Payments table", "Ödemeler tablosu")}><table><thead><tr><th scope="col">{l("Order", "Sipariş")}</th><th scope="col">{l("Amount", "Tutar")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Reconciliation", "Mutabakat")}</th><th scope="col">{l("Created", "Oluşturulma")}</th>{!admin && <th scope="col">{l("Action", "İşlem")}</th>}</tr></thead><tbody>{state.data.items.map((payment) => <tr key={payment.id}><td>{payment.order_reference}</td><td>{money(payment.amount_minor, payment.currency, locale)}</td><td><span className="status-pill">{payment.status}</span></td><td>{payment.reconciliation_required === true ? l("Required", "Gerekli") : l("No", "Hayır")}</td><td>{dateTime(payment.created_at, locale)}</td>{!admin && <td><button className="text-button" type="button" onClick={() => void showDetail(payment.id)}>{l("Details", "Ayrıntı")}</button></td>}</tr>)}</tbody></table></div>}
      <CursorNav label={l("Payment pages", "Ödeme sayfaları")} cursor={cursor} next={state.status === "ready" ? state.data.next : undefined} onFirst={() => setSearchParams(base, { replace: true })} onNext={(nextCursor) => setSearchParams({ ...base, cursor: nextCursor })} />
    </section>
    {!admin && detail !== undefined && <section className="operations-card operations-full" aria-labelledby="payment-detail-title"><h2 id="payment-detail-title">{l("Payment details", "Ödeme ayrıntısı")}</h2>
      {detail.status === "loading" && <StatePanel state="loading" />}{detail.status === "error" && <StatePanel state="error" detail={l(`Error code: ${detail.code}`, `Hata kodu: ${detail.code}`)} />}
      {detail.status === "ready" && <><dl className="metric-grid phase4-metrics"><div><dt>{l("Status", "Durum")}</dt><dd>{detail.data.status}</dd></div><div><dt>{l("Reconciliation", "Mutabakat")}</dt><dd>{detail.data.reconciliation_required === true ? l("Required", "Gerekli") : l("Not required", "Gerekli değil")}</dd></div><div><dt>{l("Attempts", "Deneme")}</dt><dd>{detail.data.attempts?.length ?? 0}</dd></div><div><dt>{l("Refunds", "İade")}</dt><dd>{detail.data.refunds?.length ?? 0}</dd></div></dl>{detail.data.attempts?.some((attempt) => attempt.ambiguous) === true && <p className="partial-notice" role="status">{l("An ambiguous provider outcome was not treated as success; status will not be finalized until reconciliation completes.", "Belirsiz sağlayıcı sonucu başarı sayılmadı; reconciliation tamamlanana kadar durum kesinleştirilmez.")}</p>}</>}
    </section>}
  </>;
}

export function InvoicesWorkspace({ client, admin = false }: { readonly client: ContractClient; readonly admin?: boolean }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams(); const rawStatus = searchParams.get("status") ?? "";
  const status = INVOICE_STATUSES.includes(rawStatus as InvoiceStatus) ? rawStatus as InvoiceStatus : undefined;
  const cursor = searchParams.get("cursor") ?? undefined; const [filter, setFilter] = useState(rawStatus);
  const [state, setState] = useState<LoadState<{ readonly items: readonly Invoice[]; readonly next?: string }>>({ status: "loading" });
  const [detail, setDetail] = useState<LoadState<Invoice> | undefined>();
  const load = useCallback((signal?: AbortSignal) => {
    setState({ status: "loading" }); const input = { limit: 50, ...(cursor === undefined ? {} : { cursor }), ...(status === undefined ? {} : { status }) };
    return (admin ? client.adminListInvoices(input, signal) : client.listInvoices(input, signal))
      .then((page) => setState({ status: "ready", data: { items: page.items, ...(page.next_cursor === undefined ? {} : { next: page.next_cursor }) } }))
      .catch((error: unknown) => { if (!signal?.aborted) setState({ status: "error", code: failed(error) }); });
  }, [admin, client, cursor, status]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  async function showDetail(id: string) { setDetail({ status: "loading" }); try { setDetail({ status: "ready", data: await client.getInvoice(id) }); } catch (error: unknown) { setDetail({ status: "error", code: failed(error) }); } }
  function apply(event: FormEvent) { event.preventDefault(); setSearchParams(INVOICE_STATUSES.includes(filter as InvoiceStatus) ? { status: filter } : {}, { replace: true }); }
  const base = status === undefined ? {} : { status };
  return <>
    <section className="operations-card operations-full" aria-labelledby="invoice-filter-title"><h2 id="invoice-filter-title">{l("Invoice filters", "Fatura filtreleri")}</h2><form className="filter-grid" onSubmit={apply}><label htmlFor="invoice-status-filter">{l("Status", "Durum")}<select id="invoice-status-filter" value={filter} onChange={(event) => setFilter(event.target.value)}><option value="">{l("All", "Tümü")}</option>{INVOICE_STATUSES.map((value) => <option key={value}>{value}</option>)}</select></label><button className="secondary-button">{l("Apply filter", "Filtreyi uygula")}</button></form></section>
    <section className="operations-card operations-full" aria-labelledby="invoice-results-title"><div className="operations-card-heading"><h2 id="invoice-results-title">{l("Invoice metadata records", "Fatura metadata kayıtları")}</h2><button className="text-button" type="button" onClick={() => void load()}>{l("Refresh", "Yenile")}</button></div>
      {state.status === "loading" && <StatePanel state="loading" />}{state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}{state.status === "ready" && state.data.items.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Invoices table", "Faturalar tablosu")}><table><thead><tr><th scope="col">{l("Reference", "Referans")}</th><th scope="col">{l("Total", "Tutar")}</th><th scope="col">{l("Tax", "Vergi")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Created", "Oluşturulma")}</th>{!admin && <th scope="col">{l("Action", "İşlem")}</th>}</tr></thead><tbody>{state.data.items.map((invoice) => <tr key={invoice.id}><td>{invoice.invoice_reference}</td><td>{money(invoice.total_minor, invoice.currency, locale)}</td><td>{money(invoice.tax_minor, invoice.currency, locale)}</td><td><span className="status-pill">{invoice.status}</span></td><td>{dateTime(invoice.created_at, locale)}</td>{!admin && <td><button className="text-button" type="button" onClick={() => void showDetail(invoice.id)}>{l("Details", "Ayrıntı")}</button></td>}</tr>)}</tbody></table></div>}
      <CursorNav label={l("Invoice pages", "Fatura sayfaları")} cursor={cursor} next={state.status === "ready" ? state.data.next : undefined} onFirst={() => setSearchParams(base, { replace: true })} onNext={(nextCursor) => setSearchParams({ ...base, cursor: nextCursor })} />
    </section>
    {!admin && detail !== undefined && <section className="operations-card operations-full" aria-labelledby="invoice-detail-title"><h2 id="invoice-detail-title">{l("Immutable invoice details", "Değiştirilemez fatura ayrıntısı")}</h2>
      {detail.status === "loading" && <StatePanel state="loading" />}{detail.status === "error" && <StatePanel state="error" detail={l(`Error code: ${detail.code}`, `Hata kodu: ${detail.code}`)} />}
      {detail.status === "ready" && <><p className="field-help">{l("Raw bucket keys and signed URLs are never exposed; document access is authorized separately.", "Ham bucket anahtarı veya imzalı URL gösterilmez; belge erişimi ayrı yetkilendirilir.")}</p><dl className="metric-grid phase4-metrics"><div><dt>{l("Subtotal", "Ara toplam")}</dt><dd>{money(detail.data.subtotal_minor, detail.data.currency, locale)}</dd></div><div><dt>{l("Tax", "Vergi")}</dt><dd>{money(detail.data.tax_minor, detail.data.currency, locale)}</dd></div><div><dt>{l("Total", "Toplam")}</dt><dd>{money(detail.data.total_minor, detail.data.currency, locale)}</dd></div><div><dt>{l("Document digest", "Belge delili")}</dt><dd>{detail.data.issued_document_sha256 === undefined || detail.data.issued_document_sha256 === null ? l("Not yet issued", "Henüz yok") : `SHA-256 …${detail.data.issued_document_sha256.slice(-8)}`}</dd></div></dl>{(detail.data.lines?.length ?? 0) === 0 ? <StatePanel state="empty" /> : <div className="table-scroll" tabIndex={0} aria-label={l("Invoice line items table", "Fatura satırları tablosu")}><table><thead><tr><th scope="col">{l("Line", "Satır")}</th><th scope="col">{l("Description", "Açıklama")}</th><th scope="col">{l("Quantity", "Adet")}</th><th scope="col">{l("Total", "Toplam")}</th></tr></thead><tbody>{detail.data.lines?.map((line) => <tr key={line.id}><td>{line.line_number}</td><td>{line.description}</td><td>{line.quantity}</td><td>{money(line.total_minor, detail.data.currency, locale)}</td></tr>)}</tbody></table></div>}</>}
    </section>}
  </>;
}

export function ReportWorkspace({ client, initialCode }: { readonly client: ContractClient; readonly initialCode: FinancialReportCode }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const allowedCodes: readonly FinancialReportCode[] = initialCode === "delivery" ? ["delivery", "latency"] : [initialCode];
  const rawCode = searchParams.get("report_code") ?? initialCode;
  const reportCode = allowedCodes.includes(rawCode as FinancialReportCode) ? rawCode as FinancialReportCode : initialCode;
  const exportCursor = searchParams.get("export_cursor") ?? undefined;
  const rawExportStatus = searchParams.get("export_status") ?? "";
  const exportStatus = EXPORT_STATUSES.includes(rawExportStatus as ExportStatus) ? rawExportStatus as ExportStatus : undefined;
  const defaultRange = useMemo(() => ({ from: localDateTime(7), until: localDateTime() }), []);
  const [from, setFrom] = useState(defaultRange.from); const [until, setUntil] = useState(defaultRange.until);
  const [appliedRange, setAppliedRange] = useState(() => ({
    from: rfc3339(defaultRange.from), until: rfc3339(defaultRange.until),
  }));
  const [selectedCode, setSelectedCode] = useState<FinancialReportCode>(reportCode);
  const [report, setReport] = useState<LoadState<FinancialReport>>({ status: "loading" });
  const [exports, setExports] = useState<LoadState<{ readonly items: readonly ExportJob[]; readonly next?: string }>>(
    client.hasPermission("reports.export") ? { status: "loading" } : { status: "permission" },
  );
  const [format, setFormat] = useState<ExportFormat>("csv"); const [reason, setReason] = useState("operator_export");
  const [selectedExportStatus, setSelectedExportStatus] = useState(exportStatus ?? "");
  const [busy, setBusy] = useState(false); const [refreshingJobId, setRefreshingJobId] = useState("");
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canExport = client.canMutate("reports.export");

  const loadReport = useCallback((signal?: AbortSignal) => {
    setReport({ status: "loading" });
    return client.getFinancialReport(reportCode, appliedRange, signal)
      .then((data) => setReport({ status: "ready", data }))
      .catch((error: unknown) => { if (!signal?.aborted) setReport({ status: "error", code: failed(error) }); });
  }, [appliedRange, client, reportCode]);

  const loadExports = useCallback((signal?: AbortSignal) => {
    if (!client.hasPermission("reports.export")) { setExports({ status: "permission" }); return Promise.resolve(); }
    setExports({ status: "loading" });
    return client.listReportExports({ limit: 50, report_code: reportCode, ...(exportCursor === undefined ? {} : { cursor: exportCursor }), ...(exportStatus === undefined ? {} : { status: exportStatus }) }, signal)
      .then((page) => setExports({ status: "ready", data: { items: page.items, ...(page.next_cursor === undefined ? {} : { next: page.next_cursor }) } }))
      .catch((error: unknown) => { if (!signal?.aborted) setExports({ status: "error", code: failed(error) }); });
  }, [client, exportCursor, exportStatus, reportCode]);

  useEffect(() => { const controller = new AbortController(); void loadReport(controller.signal); return () => controller.abort(); }, [loadReport]);
  useEffect(() => { const controller = new AbortController(); void loadExports(controller.signal); return () => controller.abort(); }, [loadExports]);

  const columns = useMemo(() => report.status === "ready"
    ? [...new Set(report.data.rows.flatMap((row) => Object.keys(row)))].slice(0, 32)
    : [], [report]);

  function applyReport(event: FormEvent) {
    event.preventDefault();
    let nextRange: { readonly from: string; readonly until: string };
    try {
      nextRange = { from: rfc3339(from), until: rfc3339(until) };
    } catch {
      setMessage({
        en: "Error: Select valid start and end timestamps.",
        tr: "Hata: Geçerli bir başlangıç ve bitiş zamanı seçin.",
        isError: true,
      });
      return;
    }
    const duration = Date.parse(nextRange.until) - Date.parse(nextRange.from);
    if (duration <= 0 || duration > 366 * 86_400_000) {
      setMessage({
        en: "Error: Report range must be positive and at most 366 days.",
        tr: "Hata: Rapor aralığı pozitif ve en fazla 366 gün olmalıdır.",
        isError: true,
      });
      return;
    }
    setMessage(undefined);
    setAppliedRange(nextRange);
    const next = new URLSearchParams(searchParams); next.delete("export_cursor");
    if (selectedCode === initialCode) next.delete("report_code"); else next.set("report_code", selectedCode);
    setSearchParams(next, { replace: true });
  }

  async function enqueue(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canExport) {
      setMessage({
        en: "Error: Export is disabled without reports.export permission and valid CSRF protection.",
        tr: "Hata: reports.export yetkisi ve geçerli CSRF koruması olmadan dışa aktarma kapalıdır.",
        isError: true,
      });
      return;
    }
    setBusy(true); setMessage(undefined);
    try {
      const job = await client.enqueueReportExport({ report_code: reportCode, format, filters: appliedRange, reason_code: reason });
      setMessage({
        en: `Export queued: ${job.status}.`,
        tr: `Dışa aktarma kuyruğa alındı: ${job.status}.`,
        isError: false,
      });
      setExports((current) => current.status === "ready" ? { status: "ready", data: { ...current.data, items: [job, ...current.data.items.filter((item) => item.id !== job.id)] } } : current);
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to start export (${code}).`,
        tr: `Hata: Dışa aktarma başlatılamadı (${code}).`,
        isError: true,
      });
    }
    finally { setBusy(false); }
  }

  async function refreshJob(job: ExportJob) {
    setRefreshingJobId(job.id); setMessage(undefined);
    try {
      const current = await client.getReportExport(job.id);
      setExports((state) => state.status === "ready" ? { status: "ready", data: { ...state.data, items: state.data.items.map((item) => item.id === current.id ? current : item) } } : state);
      setMessage({
        en: `Export status refreshed: ${current.status}.`,
        tr: `Dışa aktarma durumu yenilendi: ${current.status}.`,
        isError: false,
      });
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to fetch export status (${code}).`,
        tr: `Hata: Dışa aktarma durumu alınamadı (${code}).`,
        isError: true,
      });
    }
    finally { setRefreshingJobId(""); }
  }

  function applyExportFilter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = new URLSearchParams(searchParams);
    next.delete("export_cursor");
    if (EXPORT_STATUSES.includes(selectedExportStatus as ExportStatus)) {
      next.set("export_status", selectedExportStatus);
    } else {
      next.delete("export_status");
    }
    setSearchParams(next, { replace: true });
  }

  const partial = (report.status === "ready" && exports.status === "error") || (report.status === "error" && exports.status === "ready");
  const exportBase = () => ({ ...(reportCode === initialCode ? {} : { report_code: reportCode }), ...(exportStatus === undefined ? {} : { export_status: exportStatus }) });
  return <>
    {partial && <p className="operations-full partial-notice" role="status">{l("Partial results: only accessible data from the report and export sections is shown.", "Kısmi sonuç: rapor ve dışa aktarma bölümlerinden yalnız erişilebilen veri gösteriliyor.")}</p>}
    <section className="operations-card operations-full" aria-labelledby="report-filter-title"><h2 id="report-filter-title">{l("Source-of-truth report", "Kaynak-doğruluk raporu")}</h2>
      <form className="filter-grid" onSubmit={applyReport}>
        <label htmlFor="report-code">{l("Report", "Rapor")}<select id="report-code" value={selectedCode} onChange={(event) => setSelectedCode(event.target.value as FinancialReportCode)}>{allowedCodes.map((code) => <option key={code}>{code}</option>)}</select></label>
        <label htmlFor="report-from">{l("From", "Başlangıç")}<input id="report-from" required type="datetime-local" value={from} onChange={(event) => setFrom(event.target.value)} /></label>
        <label htmlFor="report-until">{l("Until", "Bitiş")}<input id="report-until" required type="datetime-local" value={until} onChange={(event) => setUntil(event.target.value)} /></label>
        <button className="secondary-button">{l("Run report", "Raporu çalıştır")}</button>
      </form>
      <p className="field-help">{l("Ranges up to 366 days are computed directly from the PostgreSQL source-of-truth store.", "En fazla 366 günlük aralık PostgreSQL kaynak-doğruluk verisinden hesaplanır.")}</p>
    </section>
    <section className="operations-card operations-full" aria-labelledby="report-results-title"><h2 id="report-results-title">{l(`${reportCode} report`, `${reportCode} raporu`)}</h2>
      {report.status === "loading" && <StatePanel state="loading" />}{report.status === "error" && <StatePanel state="error" detail={l(`Error code: ${report.code}`, `Hata kodu: ${report.code}`)} />}{report.status === "ready" && report.data.rows.length === 0 && <StatePanel state="empty" />}
      {report.status === "ready" && report.data.rows.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l(`${reportCode} report table`, `${reportCode} rapor tablosu`)}><table><thead><tr>{columns.map((column) => <th scope="col" key={column}>{column}</th>)}</tr></thead><tbody>{report.data.rows.map((row, index) => <tr key={`${report.data.from}-${index}`}>{columns.map((column) => <td key={column}>{row[column] === null || row[column] === undefined ? "—" : String(row[column])}</td>)}</tr>)}</tbody></table></div>}
    </section>
    <section className="operations-card operations-full" aria-labelledby="export-create-title" aria-busy={busy}><h2 id="export-create-title">{l("Asynchronous export", "Asenkron dışa aktarma")}</h2><PermissionNote allowed={canExport} permission="reports.export" />
      <p className="field-help">{l("Completed jobs return object metadata and a SHA-256 digest only; this endpoint never produces raw keys or permanent URLs.", "Tamamlanan iş yalnız object metadata ve SHA-256 delili döndürür; bu uç ham anahtar veya kalıcı URL üretmez.")}</p>
      <form className="filter-grid" onSubmit={enqueue}><label htmlFor="export-format">{l("Format", "Biçim")}<select id="export-format" value={format} onChange={(event) => setFormat(event.target.value as ExportFormat)}>{EXPORT_FORMATS.map((value) => <option key={value}>{value}</option>)}</select></label><label htmlFor="export-reason">{l("Reason code", "Gerekçe kodu")}<input id="export-reason" required pattern="[a-z][a-z0-9_]{1,62}" value={reason} onChange={(event) => setReason(event.target.value)} /></label><button className="primary-button" type="submit" disabled={!canExport || busy}>{busy ? l("Queueing…", "Kuyruğa alınıyor…") : l("Start export", "Dışa aktarmayı başlat")}</button></form>
    </section>
    <ActionMessage message={message} />
    <section className="operations-card operations-full" aria-labelledby="export-list-title" aria-busy={exports.status === "loading" || refreshingJobId !== ""}><div className="operations-card-heading"><h2 id="export-list-title">{l("Export jobs", "Dışa aktarma işleri")}</h2><button className="text-button" type="button" disabled={exports.status === "permission" || exports.status === "loading" || refreshingJobId !== ""} onClick={() => void loadExports()}>{l("Refresh", "Yenile")}</button></div>
      <form className="filter-grid" aria-label={l("Export filter", "Dışa aktarma filtresi")} onSubmit={applyExportFilter}><label htmlFor="export-status-filter">{l("Status", "Durum")}<select id="export-status-filter" value={selectedExportStatus} onChange={(event) => setSelectedExportStatus(event.target.value)}><option value="">{l("All", "Tümü")}</option>{EXPORT_STATUSES.map((value) => <option key={value}>{value}</option>)}</select></label><button className="secondary-button" type="submit" disabled={exports.status === "permission" || exports.status === "loading"}>{l("Apply filter", "Filtreyi uygula")}</button></form>
      {exports.status === "permission" && <StatePanel state="permission" />}{exports.status === "loading" && <StatePanel state="loading" />}{exports.status === "error" && <StatePanel state="error" detail={l(`Error code: ${exports.code}`, `Hata kodu: ${exports.code}`)} />}{exports.status === "ready" && exports.data.items.length === 0 && <StatePanel state="empty" />}
      {exports.status === "ready" && exports.data.items.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Export jobs table", "Dışa aktarma işleri tablosu")}><table><thead><tr><th scope="col">{l("Report", "Rapor")}</th><th scope="col">{l("Format", "Biçim")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Requested", "İstek")}</th><th scope="col">{l("Digest", "Delil")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead><tbody>{exports.data.items.map((job) => <tr key={job.id}><td>{job.report_code}</td><td>{job.format}</td><td><span className="status-pill">{job.status}</span></td><td>{dateTime(job.requested_at, locale)}</td><td>{job.result_content_sha256 === undefined || job.result_content_sha256 === null ? "—" : `SHA-256 …${job.result_content_sha256.slice(-8)}`}</td><td><button className="text-button" type="button" disabled={refreshingJobId !== ""} onClick={() => void refreshJob(job)}>{refreshingJobId === job.id ? l("Refreshing…", "Yenileniyor…") : l("Refresh status", "Durumu yenile")}</button></td></tr>)}</tbody></table></div>}
      <CursorNav label={l("Export pages", "Dışa aktarma sayfaları")} cursor={exportCursor} next={exports.status === "ready" ? exports.data.next : undefined} onFirst={() => setSearchParams(exportBase(), { replace: true })} onNext={(nextCursor) => setSearchParams({ ...exportBase(), export_cursor: nextCursor })} />
    </section>
  </>;
}

export function AdminPricingWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [state, setState] = useState<LoadState<readonly PriceList[]>>({ status: "loading" });
  const [name, setName] = useState(""); const [currency, setCurrency] = useState("TRY");
  const [effectiveFrom, setEffectiveFrom] = useState(localDateTime()); const [effectiveUntil, setEffectiveUntil] = useState("");
  const [approver, setApprover] = useState(""); const [evidence, setEvidence] = useState("");
  const [operator, setOperator] = useState("*"); const [messageClass, setMessageClass] = useState<MessageClass>("commercial");
  const [minSegments, setMinSegments] = useState("1"); const [maxSegments, setMaxSegments] = useState("");
  const [unitMinor, setUnitMinor] = useState(""); const [reason, setReason] = useState("approved_price_version");
  const [confirmed, setConfirmed] = useState(false); const [busy, setBusy] = useState(false); const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("finance.pricing.manage");
  const load = useCallback((signal?: AbortSignal) => { setState({ status: "loading" }); return client.adminGetCurrentPricing(signal).then((data) => setState({ status: "ready", data })).catch((error: unknown) => { if (!signal?.aborted) setState({ status: "error", code: failed(error) }); }); }, [client]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setMessage(undefined);
    try {
      const created = await client.createApprovedPriceList({
        name, currency, effective_from: rfc3339(effectiveFrom), ...(effectiveUntil === "" ? {} : { effective_until: rfc3339(effectiveUntil) }),
        approver_id: approver, approval_evidence_sha256: evidence,
        rules: [{ operator_code: operator, message_class: messageClass, min_segments: Number(minSegments), ...(maxSegments === "" ? {} : { max_segments: Number(maxSegments) }), unit_minor: Number(unitMinor), capability_snapshot: { source: "platform_finance_ui" } }],
        reason_code: reason,
      });
      setMessage({
        en: `${created.name} version ${created.version} created with independent approval evidence.`,
        tr: `${created.name} sürüm ${created.version} bağımsız onay deliliyle oluşturuldu.`,
        isError: false,
      }); setConfirmed(false); await load();
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to create price version (${code}).`,
        tr: `Hata: Fiyat sürümü oluşturulamadı (${code}).`,
        isError: true,
      });
    }
    finally { setBusy(false); }
  }
  return <>
    <ResourceSection id="admin-pricing-list-title" title={l("Active approved price versions", "Geçerli onaylı fiyat sürümleri")} state={state} empty={(value) => value.length === 0}>{(items) => <div className="table-scroll" tabIndex={0} aria-label={l("Price versions table", "Fiyat sürümleri tablosu")}><table><thead><tr><th scope="col">{l("Name", "Ad")}</th><th scope="col">{l("Version", "Sürüm")}</th><th scope="col">{l("Currency", "Para birimi")}</th><th scope="col">{l("Effective from", "Başlangıç")}</th><th scope="col">{l("Rules", "Kural")}</th></tr></thead><tbody>{items.map((item) => <tr key={item.id ?? item.price_list_id ?? `${item.name}-${item.version}`}><td>{item.name}</td><td>{item.version}</td><td>{item.currency}</td><td>{dateTime(item.effective_from, locale)}</td><td>{item.rule_count ?? item.rules?.length ?? "—"}</td></tr>)}</tbody></table></div>}</ResourceSection>
    <section className="operations-card operations-full danger-zone" aria-labelledby="admin-pricing-create-title"><h2 id="admin-pricing-create-title">{l("Create approved price version", "Onaylı fiyat sürümü oluştur")}</h2><PermissionNote allowed={canManage} permission="finance.pricing.manage" /><p className="field-help">{l("The server re-verifies platform step-up authentication, an active distinct approver, approval permission, SHA-256 evidence, and non-overlapping effective dates.", "Sunucu platform step-up, aktif ve farklı approver, approval permission, SHA-256 evidence ve çakışmayan tarih aralığını yeniden doğrular.")}</p>
      <form className="operations-form phase5-form-grid" onSubmit={create}>
        <label htmlFor="price-name">{l("Version name", "Sürüm adı")}<input id="price-name" required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} /></label><label htmlFor="price-currency">{l("Currency", "Para birimi")}<input id="price-currency" required pattern="[A-Z]{3}" maxLength={3} value={currency} onChange={(event) => setCurrency(event.target.value.toUpperCase())} /></label>
        <label htmlFor="price-from">{l("Effective from", "Geçerlilik başlangıcı")}<input id="price-from" required type="datetime-local" value={effectiveFrom} onChange={(event) => setEffectiveFrom(event.target.value)} /></label><label htmlFor="price-until">{l("Effective until (optional)", "Geçerlilik bitişi (opsiyonel)")}<input id="price-until" type="datetime-local" value={effectiveUntil} onChange={(event) => setEffectiveUntil(event.target.value)} /></label>
        <label htmlFor="price-approver">{l("Distinct approver ID", "Farklı approver kimliği")}<input id="price-approver" required pattern={UUID_INPUT_PATTERN} value={approver} onChange={(event) => setApprover(event.target.value)} /></label><label htmlFor="price-evidence">{l("Approval evidence SHA-256", "Onay delili SHA-256")}<input id="price-evidence" required pattern={HASH_INPUT_PATTERN} minLength={64} maxLength={64} value={evidence} onChange={(event) => setEvidence(event.target.value)} /></label>
        <label htmlFor="price-operator">{l("Operator code", "Operatör kodu")}<input id="price-operator" required pattern="\*|[A-Z0-9][A-Z0-9_-]{1,31}" value={operator} onChange={(event) => setOperator(event.target.value)} /></label><label htmlFor="price-class">{l("Message class", "Mesaj sınıfı")}<select id="price-class" value={messageClass} onChange={(event) => setMessageClass(event.target.value as MessageClass)}><option>commercial</option><option>transactional</option><option>informational</option><option>otp</option></select></label>
        <label htmlFor="price-min-segments">{l("Minimum segments", "Minimum segment")}<input id="price-min-segments" required type="number" min="1" max="999999999" value={minSegments} onChange={(event) => setMinSegments(event.target.value)} /></label><label htmlFor="price-max-segments">{l("Maximum segments (optional)", "Maksimum segment (opsiyonel)")}<input id="price-max-segments" type="number" min={minSegments} max="999999999" value={maxSegments} onChange={(event) => setMaxSegments(event.target.value)} /></label>
        <label htmlFor="price-unit">{l("Unit amount (minor units)", "Birim tutar (minör)")}<input id="price-unit" required type="number" min="1" step="1" value={unitMinor} onChange={(event) => setUnitMinor(event.target.value)} /></label><label htmlFor="price-reason">{l("Reason code", "Gerekçe kodu")}<input id="price-reason" required pattern="[a-z][a-z0-9_]{1,62}" value={reason} onChange={(event) => setReason(event.target.value)} /></label>
        <label className="phase4-check phase5-form-span" htmlFor="price-confirm"><input id="price-confirm" type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{l("I confirm the approver is distinct from the acting operator and the evidence hash has been verified.", "Approver’ın işlemi yapan kullanıcıdan farklı olduğunu ve evidence hash’inin doğrulandığını onaylıyorum.")}</label>
        <button className="danger-button phase5-form-span" disabled={!canManage || !confirmed || busy}>{busy ? l("Creating…", "Oluşturuluyor…") : l("Create price version with step-up", "Step-up ile fiyat sürümünü oluştur")}</button>
      </form>
    </section><ActionMessage message={message} />
  </>;
}

export function AdminTaxesWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [state, setState] = useState<LoadState<readonly TaxRule[]>>({ status: "loading" });
  const [vat, setVat] = useState("2000"); const [oiv, setOiv] = useState("1000"); const [effectiveFrom, setEffectiveFrom] = useState(localDateTime()); const [effectiveUntil, setEffectiveUntil] = useState("");
  const [decisionReference, setDecisionReference] = useState(""); const [approver, setApprover] = useState(""); const [evidence, setEvidence] = useState(""); const [reason, setReason] = useState("approved_tax_version");
  const [confirmed, setConfirmed] = useState(false); const [busy, setBusy] = useState(false); const [message, setMessage] = useState<ActionNotice | undefined>(undefined); const canManage = client.canMutate("finance.taxes.manage");
  const load = useCallback((signal?: AbortSignal) => { setState({ status: "loading" }); return client.adminGetCurrentTaxRules(signal).then((data) => setState({ status: "ready", data })).catch((error: unknown) => { if (!signal?.aborted) setState({ status: "error", code: failed(error) }); }); }, [client]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setMessage(undefined);
    try {
      const created = await client.createApprovedTaxRules({ rules: [
        { tax_type: "VAT", rate_basis_points: Number(vat), calculation_order: 1, compound_on_previous: false },
        { tax_type: "OIV", rate_basis_points: Number(oiv), calculation_order: 2, compound_on_previous: true },
      ], effective_from: rfc3339(effectiveFrom), ...(effectiveUntil === "" ? {} : { effective_until: rfc3339(effectiveUntil) }), external_decision_reference: decisionReference, approver_id: approver, approval_evidence_sha256: evidence, reason_code: reason });
      setMessage({
        en: `Tax decision ${created.external_decision_reference} created with two distinct rules.`,
        tr: `${created.external_decision_reference} vergi kararı iki bağımsız kuralla oluşturuldu.`,
        isError: false,
      }); setConfirmed(false); await load();
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to create tax version (${code}).`,
        tr: `Hata: Vergi sürümü oluşturulamadı (${code}).`,
        isError: true,
      });
    } finally { setBusy(false); }
  }
  return <>
    <ResourceSection id="admin-tax-list-title" title={l("Current tax rules", "Geçerli vergi kuralları")} state={state} empty={(value) => value.length === 0}>{(items) => <div className="table-scroll" tabIndex={0} aria-label={l("Tax rules table", "Vergi kuralları tablosu")}><table><thead><tr><th scope="col">{l("Type", "Tür")}</th><th scope="col">{l("Rate", "Oran")}</th><th scope="col">{l("Order", "Sıra")}</th><th scope="col">{l("Version", "Sürüm")}</th><th scope="col">{l("Decision", "Karar")}</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}><td>{item.tax_type}</td><td>{formatPercent(item.rate_basis_points, locale)}</td><td>{item.calculation_order}</td><td>{item.version}</td><td>{item.external_decision_reference ?? "—"}</td></tr>)}</tbody></table></div>}</ResourceSection>
    <section className="operations-card operations-full danger-zone" aria-labelledby="admin-tax-create-title"><h2 id="admin-tax-create-title">{l("Create approved VAT/OIV version", "Onaylı VAT/OIV sürümü oluştur")}</h2><PermissionNote allowed={canManage} permission="finance.taxes.manage" /><p className="field-help">{l("Two unique tax types and calculation orders are required; the server enforces step-up authentication and a distinct approver.", "İki benzersiz vergi türü ve hesaplama sırası zorunludur; sunucu step-up ve farklı approver kontrolünü yapar.")}</p>
      <form className="operations-form phase5-form-grid" onSubmit={create}>
        <label htmlFor="tax-vat">{l("VAT (basis points)", "VAT (basis point)")}<input id="tax-vat" required type="number" min="0" max="10000" value={vat} onChange={(event) => setVat(event.target.value)} /></label><label htmlFor="tax-oiv">{l("OIV (basis points)", "OIV (basis point)")}<input id="tax-oiv" required type="number" min="0" max="10000" value={oiv} onChange={(event) => setOiv(event.target.value)} /></label>
        <label htmlFor="tax-from">{l("Effective from", "Geçerlilik başlangıcı")}<input id="tax-from" required type="datetime-local" value={effectiveFrom} onChange={(event) => setEffectiveFrom(event.target.value)} /></label><label htmlFor="tax-until">{l("Effective until (optional)", "Geçerlilik bitişi (opsiyonel)")}<input id="tax-until" type="datetime-local" value={effectiveUntil} onChange={(event) => setEffectiveUntil(event.target.value)} /></label>
        <label htmlFor="tax-decision">{l("External decision reference", "Dış karar referansı")}<input id="tax-decision" required maxLength={200} value={decisionReference} onChange={(event) => setDecisionReference(event.target.value)} /></label><label htmlFor="tax-approver">{l("Distinct approver ID", "Farklı approver kimliği")}<input id="tax-approver" required pattern={UUID_INPUT_PATTERN} value={approver} onChange={(event) => setApprover(event.target.value)} /></label>
        <label htmlFor="tax-evidence">{l("Approval evidence SHA-256", "Onay delili SHA-256")}<input id="tax-evidence" required pattern={HASH_INPUT_PATTERN} minLength={64} maxLength={64} value={evidence} onChange={(event) => setEvidence(event.target.value)} /></label><label htmlFor="tax-reason">{l("Reason code", "Gerekçe kodu")}<input id="tax-reason" required pattern="[a-z][a-z0-9_]{1,62}" value={reason} onChange={(event) => setReason(event.target.value)} /></label>
        <label className="phase4-check phase5-form-span" htmlFor="tax-confirm"><input id="tax-confirm" type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />{l("I have verified the independent approver and external decision evidence.", "Bağımsız approver ve dış karar delilini doğruladım.")}</label><button className="danger-button phase5-form-span" disabled={!canManage || !confirmed || busy}>{busy ? l("Creating…", "Oluşturuluyor…") : l("Create tax version with step-up", "Step-up ile vergi sürümünü oluştur")}</button>
      </form>
    </section><ActionMessage message={message} />
  </>;
}

export function AdminSettlementsWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams(); const rawStatus = searchParams.get("status") ?? "";
  const status = SETTLEMENT_STATUSES.includes(rawStatus as SettlementStatus) ? rawStatus as SettlementStatus : undefined;
  const cursor = searchParams.get("cursor") ?? undefined; const [filter, setFilter] = useState(rawStatus);
  const [state, setState] = useState<LoadState<{ readonly items: readonly Settlement[]; readonly next?: string }>>({ status: "loading" });
  const [detail, setDetail] = useState<LoadState<Settlement> | undefined>(); const [selectedDifference, setSelectedDifference] = useState<SettlementDifference | undefined>();
  const [sourceObject, setSourceObject] = useState(""); const [provider, setProvider] = useState(""); const [periodStart, setPeriodStart] = useState(localDateTime(1)); const [periodEnd, setPeriodEnd] = useState(localDateTime());
  const [currency, setCurrency] = useState("TRY"); const [sourceHash, setSourceHash] = useState(""); const [openReason, setOpenReason] = useState("settlement_import"); const [openConfirmed, setOpenConfirmed] = useState(false);
  const [decision, setDecision] = useState<"accepted" | "disputed">("accepted"); const [resolutionReference, setResolutionReference] = useState(""); const [resolutionReason, setResolutionReason] = useState(""); const [decisionConfirmed, setDecisionConfirmed] = useState(false);
  const [busy, setBusy] = useState(false); const [message, setMessage] = useState<ActionNotice | undefined>(undefined); const canManage = client.canMutate("finance.reconciliation.manage");
  const load = useCallback((signal?: AbortSignal) => { setState({ status: "loading" }); return client.listSettlements({ limit: 50, ...(cursor === undefined ? {} : { cursor }), ...(status === undefined ? {} : { status }) }, signal).then((page) => setState({ status: "ready", data: { items: page.items, ...(page.next_cursor === undefined ? {} : { next: page.next_cursor }) } })).catch((error: unknown) => { if (!signal?.aborted) setState({ status: "error", code: failed(error) }); }); }, [client, cursor, status]);
  useEffect(() => { const controller = new AbortController(); void load(controller.signal); return () => controller.abort(); }, [load]);
  async function showDetail(id: string) { setDetail({ status: "loading" }); setSelectedDifference(undefined); try { setDetail({ status: "ready", data: await client.getSettlement(id) }); } catch (error: unknown) { setDetail({ status: "error", code: failed(error) }); } }
  async function open(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setMessage(undefined);
    try {
      const created = await client.openSettlement({ source_object_id: sourceObject, provider_code: provider, period_start: rfc3339(periodStart), period_end: rfc3339(periodEnd), currency, source_content_sha256: sourceHash, reason_code: openReason });
      setMessage({
        en: `${created.provider_code} settlement opened in processing state.`,
        tr: `${created.provider_code} mutabakatı processing durumunda açıldı.`,
        isError: false,
      }); setOpenConfirmed(false); await load(); await showDetail(created.id);
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to open settlement (${code}).`,
        tr: `Hata: Mutabakat açılamadı (${code}).`,
        isError: true,
      });
    } finally { setBusy(false); }
  }
  async function decide(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); if (detail?.status !== "ready" || selectedDifference === undefined) return;
    setBusy(true); setMessage(undefined);
    try {
      const result = await client.decideSettlementDifference(detail.data.id, selectedDifference.id, { decision, resolution_reference: resolutionReference, resolution_reason: resolutionReason });
      setMessage({
        en: `Settlement difference closed as ${result.status}${result.replayed === true ? " (idempotent replay)" : ""}.`,
        tr: `Mutabakat farkı ${result.status} kararıyla kapatıldı${result.replayed === true ? " (idempotent replay)" : ""}.`,
        isError: false,
      }); setDecisionConfirmed(false); setSelectedDifference(undefined); await showDetail(detail.data.id); await load();
    } catch (error: unknown) {
      const code = failed(error);
      setMessage({
        en: `Error: Failed to apply settlement difference decision (${code}).`,
        tr: `Hata: Mutabakat farkı kararı uygulanamadı (${code}).`,
        isError: true,
      });
    } finally { setBusy(false); }
  }
  function apply(event: FormEvent) { event.preventDefault(); setSearchParams(SETTLEMENT_STATUSES.includes(filter as SettlementStatus) ? { status: filter } : {}, { replace: true }); }
  const base = status === undefined ? {} : { status };
  return <>
    <section className="operations-card operations-full" aria-labelledby="settlement-filter-title"><h2 id="settlement-filter-title">{l("Settlement filters", "Mutabakat filtreleri")}</h2><form className="filter-grid" onSubmit={apply}><label htmlFor="settlement-status-filter">{l("Status", "Durum")}<select id="settlement-status-filter" value={filter} onChange={(event) => setFilter(event.target.value)}><option value="">{l("All", "Tümü")}</option>{SETTLEMENT_STATUSES.map((value) => <option key={value}>{value}</option>)}</select></label><button className="secondary-button">{l("Apply filter", "Filtreyi uygula")}</button></form></section>
    <section className="operations-card operations-full" aria-labelledby="settlement-list-title"><div className="operations-card-heading"><h2 id="settlement-list-title">{l("Provider settlements", "Provider mutabakatları")}</h2><button className="text-button" type="button" onClick={() => void load()}>{l("Refresh", "Yenile")}</button></div>
      {state.status === "loading" && <StatePanel state="loading" />}{state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}{state.status === "ready" && state.data.items.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.items.length > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Settlements table", "Mutabakatlar tablosu")}><table><thead><tr><th scope="col">Provider</th><th scope="col">{l("Period", "Dönem")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Differences", "Fark")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead><tbody>{state.data.items.map((item) => <tr key={item.id}><td>{item.provider_code}</td><td>{dateTime(item.period_start, locale)} – {dateTime(item.period_end, locale)}</td><td><span className="status-pill">{item.status}</span></td><td>{item.difference_count ?? "—"}</td><td><button className="text-button" type="button" onClick={() => void showDetail(item.id)}>{l("Review differences", "Farkları incele")}</button></td></tr>)}</tbody></table></div>}
      <CursorNav label={l("Settlement pages", "Mutabakat sayfaları")} cursor={cursor} next={state.status === "ready" ? state.data.next : undefined} onFirst={() => setSearchParams(base, { replace: true })} onNext={(nextCursor) => setSearchParams({ ...base, cursor: nextCursor })} />
    </section>
    <section className="operations-card operations-full danger-zone" aria-labelledby="settlement-open-title"><h2 id="settlement-open-title">{l("Open settlement from verified CDR object", "Doğrulanmış CDR nesnesinden mutabakat aç")}</h2><PermissionNote allowed={canManage} permission="finance.reconciliation.manage" /><p className="field-help">{l("The server enforces step-up authentication and re-verifies tenant scope, quarantine bucket, available status, ClamAV clean scan, and checksum match.", "Sunucu step-up uygular; nesnenin tenant kapsamı, quarantine bucket’ı, available durumu, ClamAV clean sonucu ve checksum eşleşmesi tekrar doğrulanır.")}</p>
      <form className="operations-form phase5-form-grid" onSubmit={open}>
        <label htmlFor="settlement-object">{l("Object metadata ID", "Nesne metadata kimliği")}<input id="settlement-object" required pattern={UUID_INPUT_PATTERN} value={sourceObject} onChange={(event) => setSourceObject(event.target.value)} /></label><label htmlFor="settlement-provider">{l("Provider code", "Provider kodu")}<input id="settlement-provider" required pattern="[a-z][a-z0-9_-]{1,31}" maxLength={32} value={provider} onChange={(event) => setProvider(event.target.value)} /></label>
        <label htmlFor="settlement-start">{l("Period start", "Dönem başlangıcı")}<input id="settlement-start" required type="datetime-local" value={periodStart} onChange={(event) => setPeriodStart(event.target.value)} /></label><label htmlFor="settlement-end">{l("Period end", "Dönem bitişi")}<input id="settlement-end" required type="datetime-local" value={periodEnd} onChange={(event) => setPeriodEnd(event.target.value)} /></label>
        <label htmlFor="settlement-currency">{l("Currency", "Para birimi")}<input id="settlement-currency" required pattern="[A-Z]{3}" maxLength={3} value={currency} onChange={(event) => setCurrency(event.target.value.toUpperCase())} /></label><label htmlFor="settlement-hash">{l("Source content SHA-256", "Kaynak içerik SHA-256")}<input id="settlement-hash" required pattern={HASH_INPUT_PATTERN} minLength={64} maxLength={64} value={sourceHash} onChange={(event) => setSourceHash(event.target.value)} /></label>
        <label htmlFor="settlement-reason">{l("Reason code", "Gerekçe kodu")}<input id="settlement-reason" required pattern="[a-z][a-z0-9_]{1,62}" value={openReason} onChange={(event) => setOpenReason(event.target.value)} /></label><label className="phase4-check" htmlFor="settlement-open-confirm"><input id="settlement-open-confirm" type="checkbox" checked={openConfirmed} onChange={(event) => setOpenConfirmed(event.target.checked)} />{l("I have verified the object metadata and checksum evidence.", "Doğrulanmış nesne metadata ve checksum delilini kontrol ettim.")}</label>
        <button className="danger-button phase5-form-span" disabled={!canManage || !openConfirmed || busy}>{busy ? l("Opening…", "Açılıyor…") : l("Open settlement with step-up", "Step-up ile mutabakatı aç")}</button>
      </form>
    </section><ActionMessage message={message} />
    {detail !== undefined && <section className="operations-card operations-full" aria-labelledby="settlement-detail-title"><h2 id="settlement-detail-title">{l("Settlement differences", "Mutabakat farkları")}</h2>
      {detail.status === "loading" && <StatePanel state="loading" />}{detail.status === "error" && <StatePanel state="error" detail={l(`Error code: ${detail.code}`, `Hata kodu: ${detail.code}`)} />}{detail.status === "ready" && (detail.data.differences?.length ?? 0) === 0 && <StatePanel state="empty" />}
      {detail.status === "ready" && (detail.data.differences?.length ?? 0) > 0 && <div className="table-scroll" tabIndex={0} aria-label={l("Settlement differences table", "Mutabakat farkları tablosu")}><table><thead><tr><th scope="col">{l("Type", "Tür")}</th><th scope="col">{l("Expected", "Beklenen")}</th><th scope="col">{l("Actual", "Gerçek")}</th><th scope="col">{l("Delta", "Fark")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead><tbody>{detail.data.differences?.map((difference) => <tr key={difference.id} className={selectedDifference?.id === difference.id ? "is-selected" : undefined}><td>{difference.difference_type ?? "—"}</td><td>{difference.expected_minor ?? difference.expected_segments ?? "—"}</td><td>{difference.actual_minor ?? difference.actual_segments ?? "—"}</td><td>{difference.delta_minor ?? difference.delta_segments ?? "—"}</td><td><span className="status-pill">{difference.status}</span></td><td><button className="text-button" type="button" disabled={difference.status !== "manual_review"} onClick={() => setSelectedDifference(difference)}>{l("Decide", "Karar ver")}</button></td></tr>)}</tbody></table></div>}
    </section>}
    {detail?.status === "ready" && selectedDifference !== undefined && <section className="operations-card operations-full danger-zone" aria-labelledby="settlement-decision-title"><h2 id="settlement-decision-title">{l("Independent difference decision", "Bağımsız fark kararı")}</h2><p className="field-help">{l("The server enforces platform step-up authentication and verifies inside the SQL transaction that the reviewer is distinct from the actor who opened the settlement.", "Sunucu platform step-up uygular ve reviewer’ın mutabakatı açan actor’dan farklı olduğunu SQL transaction içinde doğrular.")}</p>
      <form className="operations-form phase5-form-grid" onSubmit={decide}><label htmlFor="settlement-decision">{l("Decision", "Karar")}<select id="settlement-decision" value={decision} onChange={(event) => setDecision(event.target.value as "accepted" | "disputed")}><option value="accepted">{l("Accept", "Kabul")}</option><option value="disputed">{l("Dispute", "İtiraz")}</option></select></label><label htmlFor="settlement-resolution-reference">{l("Resolution reference", "Çözüm referansı")}<input id="settlement-resolution-reference" required maxLength={200} value={resolutionReference} onChange={(event) => setResolutionReference(event.target.value)} /></label><label className="phase5-form-span" htmlFor="settlement-resolution-reason">{l("Description", "Açıklama")}<textarea id="settlement-resolution-reason" required minLength={3} maxLength={200} value={resolutionReason} onChange={(event) => setResolutionReason(event.target.value)} /></label><label className="phase4-check phase5-form-span" htmlFor="settlement-decision-confirm"><input id="settlement-decision-confirm" type="checkbox" checked={decisionConfirmed} onChange={(event) => setDecisionConfirmed(event.target.checked)} />{l("I confirm I am not the actor who opened this settlement and have independently reviewed the evidence.", "Mutabakatı açan kişi olmadığımı ve delilleri bağımsız incelediğimi onaylıyorum.")}</label><button className="danger-button phase5-form-span" disabled={!canManage || !decisionConfirmed || busy}>{l("Apply decision with step-up", "Step-up ile kararı uygula")}</button></form>
    </section>}
  </>;
}
