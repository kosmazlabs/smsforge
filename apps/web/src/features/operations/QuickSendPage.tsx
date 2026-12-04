import { useMemo, useState, type FormEvent } from "react";

import { useRuntimeConfig } from "../../config/runtime-config-context";
import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import { useTenantSessionState } from "../onboarding/tenant-session-context";
import {
  ContractApiError,
  ContractClient,
  type MessageAcceptedResponse,
  type MessageClass,
  type MessagePreviewResponse,
  type MessageSubmissionRequest,
} from "./contract-client";

type GateValue = "ready" | "blocked" | "unknown";

export interface SendGateSnapshot {
  readonly eSignature: GateValue;
  readonly approvedHeader: GateValue;
  readonly balance: GateValue;
  readonly compliance: GateValue;
}

export interface QuickSendPageProps {
  /** Authenticated server composition may inject these facts. Browser input cannot. */
  readonly sendGate?: SendGateSnapshot;
}

const unknownGate: SendGateSnapshot = {
  eSignature: "unknown",
  approvedHeader: "unknown",
  balance: "unknown",
  compliance: "unknown",
};

export function QuickSendPage({ sendGate = unknownGate }: QuickSendPageProps) {
  const { l } = useLocale();
  const config = useRuntimeConfig();
  const { fetcher, state } = useTenantSessionState();
  const [brandId, setBrandId] = useState("");
  const [headerId, setHeaderId] = useState("");
  const [messageClass, setMessageClass] = useState<MessageClass>("transactional");
  const [body, setBody] = useState("");
  const [recipientText, setRecipientText] = useState("");
  const [sendAt, setSendAt] = useState("");
  const [duplicatePolicy, setDuplicatePolicy] = useState<"prefer_no_duplicate" | "prefer_delivery">("prefer_no_duplicate");
  const [preview, setPreview] = useState<MessagePreviewResponse>();
  const [accepted, setAccepted] = useState<MessageAcceptedResponse>();
  const [status, setStatus] = useState<"idle" | "loading" | "sending" | "error">("idle");
  const [errorCode, setErrorCode] = useState("");

  const client = useMemo(
    () => state.status === "ready"
      ? new ContractClient({
          baseUrl: config.apiBaseUrl,
          session: state.session,
          fetcher,
        })
      : undefined,
    [config.apiBaseUrl, fetcher, state],
  );
  const hasPreviewPermission = state.status === "ready" &&
    state.session.permissions.includes("messages.preview");
  const hasSendPermission = state.status === "ready" &&
    state.session.permissions.includes("messages.send");
  const allServerGatesReady = Object.values(sendGate).every((value) => value === "ready");
  const recipients = recipientText
    .split(/\r?\n/)
    .map((value) => value.trim())
    .filter((value) => value !== "");

  function requestBody(): MessageSubmissionRequest {
    return {
      brand_id: brandId.trim(),
      header_id: headerId.trim(),
      message_class: messageClass,
      body,
      recipients: recipients.map((msisdn) => ({ msisdn })),
      duplicate_policy: duplicatePolicy,
      ...(sendAt === "" ? {} : { send_at: new Date(sendAt).toISOString() }),
    };
  }

  async function previewMessage(event: FormEvent) {
    event.preventDefault();
    if (client === undefined || !hasPreviewPermission) return;
    setStatus("loading");
    setPreview(undefined);
    setAccepted(undefined);
    setErrorCode("");
    try {
      setPreview(await client.previewMessage(requestBody()));
      setStatus("idle");
    } catch (error: unknown) {
      setStatus("error");
      setErrorCode(error instanceof ContractApiError ? error.code : "preview_unavailable");
    }
  }

  async function sendMessage() {
    if (
      client === undefined || preview === undefined ||
      !hasSendPermission || !allServerGatesReady
    ) return;
    setStatus("sending");
    setAccepted(undefined);
    setErrorCode("");
    try {
      const result = await client.sendMessage(requestBody());
      setAccepted(result);
      setStatus("idle");
      setBody("");
      setRecipientText("");
      setPreview(undefined);
    } catch (error: unknown) {
      setStatus("error");
      setErrorCode(error instanceof ContractApiError ? error.code : "send_unavailable");
    }
  }

  return (
    <div className="operations-page">
      <header className="operations-heading">
        <p className="eyebrow">{l("Messaging", "Gönderim")}</p>
        <h1>{l("Quick Send", "Hızlı gönderim")}</h1>
        <p className="page-description">
          {l(
            "Content, recipients, and cost preview are calculated by the live API. Preview does not reserve balance; sending re-verifies all rules server-side.",
            "İçerik, alıcı ve maliyet önizlemesi gerçek API tarafından hesaplanır. Önizleme bakiye ayırmaz; gönderim bütün kuralları sunucuda yeniden doğrular.",
          )}
        </p>
      </header>

      {state.status === "loading" && (
        <StatusCard kind="loading" text={l("Loading authorized company context…", "Yetkili firma bağlamı yükleniyor…")} />
      )}
      {state.status === "error" && (
        <StatusCard kind="error" text={l("Authorized company context could not be loaded; sending is disabled.", "Yetkili firma bağlamı alınamadı; gönderim kapalı.")} />
      )}
      {state.status === "ready" && !hasPreviewPermission && (
        <StatusCard
          kind="permission"
          text={l(
            "You do not have message preview permission. Backend authorization cannot be bypassed.",
            "Mesaj önizleme yetkiniz yok. Backend yetkilendirmesi aşılmaz.",
          )}
        />
      )}

      {state.status === "ready" && hasPreviewPermission && (
        <>
          <form className="operations-grid" onSubmit={previewMessage}>
            <section className="operations-card">
              <h2>{l("Message details", "Mesaj bilgileri")}</h2>
              <div className="operations-form">
                <label htmlFor="brand-id">{l("Brand ID", "Marka kimliği")}
                  <input id="brand-id" value={brandId} onChange={(event) => setBrandId(event.target.value)} required autoComplete="off" />
                </label>
                <label htmlFor="header-id">{l("Approved sender ID", "Onaylı başlık kimliği")}
                  <input id="header-id" value={headerId} onChange={(event) => setHeaderId(event.target.value)} required autoComplete="off" />
                </label>
                <label htmlFor="message-class">{l("Message class", "Mesaj sınıfı")}
                  <select id="message-class" value={messageClass} onChange={(event) => setMessageClass(event.target.value as MessageClass)}>
                    <option value="otp">OTP</option>
                    <option value="transactional">{l("Transactional", "İşlemsel")}</option>
                    <option value="informational">{l("Informational", "Bilgilendirme")}</option>
                    <option value="commercial">{l("Commercial", "Ticari")}</option>
                  </select>
                </label>
                <label htmlFor="message-body">{l("Message text", "Mesaj metni")}
                  <textarea id="message-body" value={body} onChange={(event) => setBody(event.target.value)} maxLength={2_000} required />
                </label>
                <p className="field-help" aria-live="polite">
                  {l(
                    `${body.length} user characters; route and compliance suffixes are calculated in the server preview. GSM-7, Turkish NLI/UCS-2 segment count, and cost come exclusively from the server response.`,
                    `${body.length} kullanıcı karakteri; route/compliance eki sunucu önizlemesinde hesaplanır. GSM-7, Türkçe NLI/UCS-2 segment ve maliyet sonucu yalnız server yanıtından alınır.`,
                  )}
                </p>
              </div>
            </section>

            <section className="operations-card">
              <h2>{l("Recipients and scheduling", "Alıcı ve zamanlama")}</h2>
              <div className="operations-form">
                <label htmlFor="recipients">{l("Recipients — one E.164 number per line", "Alıcılar — satır başına E.164 numara")}
                  <textarea id="recipients" value={recipientText} onChange={(event) => setRecipientText(event.target.value)} required aria-describedby="recipient-help" />
                </label>
                <p id="recipient-help" className="field-help">
                  {l(
                    "Up to 1,000 recipients. Raw phone numbers are never echoed in responses or error messages.",
                    "En fazla 1.000 alıcı. Ham numaralar yanıtta veya hata metninde gösterilmez.",
                  )}
                </p>
                <label htmlFor="send-at">{l("Send time (optional)", "Gönderim zamanı (isteğe bağlı)")}
                  <input id="send-at" type="datetime-local" value={sendAt} onChange={(event) => setSendAt(event.target.value)} />
                </label>
                <label htmlFor="duplicate-policy">{l("Duplicate policy", "Tekrar politikası")}
                  <select id="duplicate-policy" value={duplicatePolicy} onChange={(event) => setDuplicatePolicy(event.target.value as "prefer_no_duplicate" | "prefer_delivery")}>
                    <option value="prefer_no_duplicate">{l("Prevent duplicates", "Tekrarı önle")}</option>
                    <option value="prefer_delivery">{l("Prioritize delivery", "Teslimatı önceliklendir")}</option>
                  </select>
                </label>
                <button className="primary-button" type="submit" disabled={status === "loading" || status === "sending"}>
                  {status === "loading" ? l("Previewing…", "Önizleniyor…") : l("Preview on server", "Sunucuda önizle")}
                </button>
              </div>
            </section>
          </form>

          <GateSummary gate={sendGate} hasSendPermission={hasSendPermission} />

          {status === "error" && (
            <div className="operations-state state-error" role="alert">
              <h2>{l("Request could not be completed", "İstek tamamlanamadı")}</h2>
              <p>
                {l("Error code:", "Hata kodu:")} <code>{errorCode}</code>.{" "}
                {l(
                  "Message body and recipient details were not included in the error display.",
                  "Mesaj veya alıcı içeriği hata alanına taşınmadı.",
                )}
              </p>
            </div>
          )}
          {preview !== undefined && (
            <PreviewSummary preview={preview} messageClass={messageClass} sendAt={sendAt} />
          )}
          <div className="button-row operations-submit">
            <button
              className="primary-button"
              type="button"
              disabled={preview === undefined || !hasSendPermission || !allServerGatesReady || status === "sending"}
              onClick={sendMessage}
              aria-describedby="send-gate-help"
            >
              {status === "sending" ? l("Submitting send request…", "Gönderim kabul ediliyor…") : l("Confirm send", "Gönderimi onayla")}
            </button>
            <p id="send-gate-help" className="field-help">
              {l(
                "Sending stays disabled until permission, e-sign, sender ID, balance, compliance, and a fresh preview are all ready.",
                "Permission, e-imza, başlık, bakiye, compliance ve güncel önizleme birlikte hazır olmadan düğme açılmaz.",
              )}
            </p>
          </div>
          {accepted !== undefined && (
            <div className="operations-state state-success" role="status">
              <h2>{l("Server durably accepted the request", "Sunucu isteği kalıcı olarak kabul etti")}</h2>
              <p>
                Batch: <code>{accepted.batch_id}</code>;{" "}
                {l(
                  `accepted ${accepted.accepted_count}, rejected ${accepted.rejected_count}.`,
                  `kabul ${accepted.accepted_count}, ret ${accepted.rejected_count}.`,
                )}
              </p>
              <p>{l("This does not guarantee carrier acceptance or final delivery.", "Bu sonuç provider kabulü veya teslimat anlamına gelmez.")}</p>
            </div>
          )}
        </>
      )}
    </div>
  );
}

function GateSummary({ gate, hasSendPermission }: { readonly gate: SendGateSnapshot; readonly hasSendPermission: boolean }) {
  const { l, locale } = useLocale();
  const values = [
    ["permission", l("Send permission", "Gönderim yetkisi"), hasSendPermission ? "ready" : "blocked"],
    ["esign", l("E-sign", "E-imza"), gate.eSignature],
    ["header", l("Approved sender ID", "Onaylı başlık"), gate.approvedHeader],
    ["balance", l("Balance", "Bakiye"), gate.balance],
    ["compliance", l("Compliance", "Compliance"), gate.compliance],
  ] as const;
  return (
    <section className="operations-card operations-full" aria-labelledby="send-gates-title">
      <h2 id="send-gates-title">{l("Send gates", "Gönderim kapıları")}</h2>
      <ul className="gate-list">
        {values.map(([key, label, value]) => (
          <li key={key}>
            <span>{label}</span>
            <strong className={`gate-${value}`}>{gateLabel(value, locale)}</strong>
          </li>
        ))}
      </ul>
    </section>
  );
}

function PreviewSummary({
  messageClass,
  preview,
  sendAt,
}: {
  readonly messageClass: MessageClass;
  readonly preview: MessagePreviewResponse;
  readonly sendAt: string;
}) {
  const { l, locale } = useLocale();
  const partial = preview.accepted_count > 0 && preview.rejected_count > 0;
  const consentDenied = preview.items.filter((item) => item.rejection?.code === "consent_denied").length;
  const otherInvalid = Math.max(0, preview.rejected_count - consentDenied);
  const segments = preview.items
    .filter((item) => item.eligible)
    .reduce((total, item) => total + (item.segments ?? 0), 0);
  return (
    <section className="operations-card operations-full" aria-labelledby="preview-title">
      <div className="operations-card-heading">
        <h2 id="preview-title">{l("Current preview", "Güncel önizleme")}</h2>
        <span className="status-pill">{l(`Policy ${preview.policy_version}`, `Politika ${preview.policy_version}`)}</span>
      </div>
      {partial && (
        <p className="partial-notice" role="status">
          {l("Partial result: some recipients are ineligible.", "Kısmi sonuç: bazı alıcılar uygun değil.")}
        </p>
      )}
      <dl className="metric-grid">
        <div><dt>{l("Eligible", "Geçerli")}</dt><dd>{preview.accepted_count}</dd></div>
        <div><dt>{l("Opt-out / consent denied", "RET/İzin reddi")}</dt><dd>{consentDenied}</dd></div>
        <div><dt>{l("Other invalid", "Diğer geçersiz")}</dt><dd>{otherInvalid}</dd></div>
        <div><dt>{l("Total segments", "Segment toplamı")}</dt><dd>{segments}</dd></div>
        <div><dt>{l("Estimated total", "Tahmini toplam")}</dt><dd>{preview.estimated_total.amount} {preview.estimated_total.currency}</dd></div>
        <div><dt>{l("Schedule", "Zamanlama")}</dt><dd>{formatSchedule(sendAt, locale)}</dd></div>
        <div>
          <dt>{l("Compliance", "Compliance")}</dt>
          <dd>{messageClass} / {preview.rejected_count === 0 ? l("eligible", "uygun") : l("contains rejections", "ret içeriyor")}</dd>
        </div>
        <div><dt>{l("Quote expires", "Teklif sonu")}</dt><dd>{formatDate(preview.quote_expires_at, locale)}</dd></div>
      </dl>
      <div className="table-scroll" tabIndex={0} aria-label={l("Masked recipient preview", "Maskeli alıcı önizlemesi")}>
        <table>
          <thead>
            <tr>
              <th scope="col">{l("#", "Sıra")}</th>
              <th scope="col">{l("Recipient", "Alıcı")}</th>
              <th scope="col">{l("Result", "Sonuç")}</th>
              <th scope="col">{l("Encoding", "Kodlama")}</th>
              <th scope="col">{l("Segments", "Segment")}</th>
            </tr>
          </thead>
          <tbody>
            {preview.items.map((item) => (
              <tr key={item.index}>
                <td>{item.index + 1}</td>
                <td>{item.masked_msisdn}</td>
                <td>
                  {item.eligible
                    ? l("Eligible", "Uygun")
                    : l(`Rejected: ${item.rejection?.code ?? "policy_rejected"}`, `Ret: ${item.rejection?.code ?? "policy_rejected"}`)}
                </td>
                <td>{item.encoding}</td>
                <td>{item.segments}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function StatusCard({ kind, text }: { readonly kind: string; readonly text: string }) {
  return <div className={`operations-state state-${kind}`} role={kind === "error" ? "alert" : "status"}><p>{text}</p></div>;
}

function gateLabel(value: string, locale: SupportedLocale): string {
  if (value === "ready") return pickLocale("Ready", "Hazır", locale);
  if (value === "blocked") return pickLocale("Blocked", "Kapalı", locale);
  return pickLocale("Unverified", "Doğrulanamadı", locale);
}

function formatDate(value: string, locale: SupportedLocale): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? pickLocale("Invalid date", "Geçersiz tarih", locale)
    : new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
        dateStyle: "short", timeStyle: "short", timeZone: "Europe/Istanbul",
      }).format(parsed);
}

function formatSchedule(value: string, locale: SupportedLocale): string {
  if (value === "") return pickLocale("Immediate", "Hemen", locale);
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? pickLocale("Invalid time", "Geçersiz zaman", locale) : formatDate(parsed.toISOString(), locale);
}
