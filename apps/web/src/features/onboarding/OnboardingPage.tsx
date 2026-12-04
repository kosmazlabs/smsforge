import { useCallback, useEffect, useState, type FormEvent } from "react";

import { useLocale } from "../../i18n";
import {
  Phase2ApiClient,
  type Application,
  type ApplicationReview,
} from "./api-client";
import {
  Phase2PageAccess,
  mutationAvailable,
  safeAPIErrorCode,
} from "./Phase2PageAccess";

interface LocalizedMessage {
  readonly en: string;
  readonly tr: string;
}

const serviceOptions = ["sms", "otp", "api", "smpp", "reseller"] as const;
const documentTypes = [
  "trade_registry",
  "tax_certificate",
  "signature_circular",
  "authority_document",
  "kep_evidence",
  "contract",
  "other",
] as const;

export function OnboardingPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">{l("Company verification", "Firma doğrulama")}</p>
      <h1>{l("Onboarding & application", "Kurulum ve başvuru")}</h1>
      <p className="page-description">
        {l(
          "Submit company details, attach clean scanned documents, and track review status. Sensitive company identifiers are never echoed back in listings.",
          "Firma bilgilerini gönderin, temiz taranmış belgeleri bağlayın ve inceleme durumunu izleyin. Hassas firma kimliği listelerde geri gösterilmez.",
        )}
      </p>
      <Phase2PageAccess permission="onboarding.read">
        {(client) => <OnboardingWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function OnboardingWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l } = useLocale();
  const [items, setItems] = useState<readonly Application[]>([]);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const [companyIdentifier, setCompanyIdentifier] = useState("");
  const [services, setServices] = useState<readonly string[]>(["sms"]);
  const [applicationId, setApplicationId] = useState("");
  const [applicationDetail, setApplicationDetail] = useState<Application>();
  const [reviews, setReviews] = useState<readonly ApplicationReview[]>([]);
  const [detailState, setDetailState] =
    useState<"idle" | "loading" | "ready" | "error">("idle");
  const [objectId, setObjectId] = useState("");
  const [documentType, setDocumentType] = useState<string>(documentTypes[0]);
  const canManage = mutationAvailable(client, "onboarding.manage");
  const messageText = message === null ? "" : l(message.en, message.tr);

  const load = useCallback((signal?: AbortSignal) => {
    setState("loading");
    return client.listApplications(signal)
      .then((page) => {
        setItems(page.items);
        setApplicationId((current) => current || page.items[0]?.id || "");
        setState("ready");
      })
      .catch((error: unknown) => {
        if (!signal?.aborted) {
          const code = safeAPIErrorCode(error);
          setMessage({ en: code, tr: code });
          setState("error");
        }
      });
  }, [client]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  useEffect(() => {
    if (applicationId === "") {
      setApplicationDetail(undefined);
      setReviews([]);
      setDetailState("idle");
      return;
    }
    const controller = new AbortController();
    setDetailState("loading");
    Promise.all([
      client.getApplication(applicationId, controller.signal),
      client.listApplicationReviews(applicationId, controller.signal),
    ]).then(([application, reviewPage]) => {
      setApplicationDetail(application);
      setReviews(reviewPage.items);
      setDetailState("ready");
    }).catch((error: unknown) => {
      if (!controller.signal.aborted) {
        const code = safeAPIErrorCode(error);
        setMessage({
          en: `Failed to load application details: ${code}`,
          tr: `Başvuru detayı alınamadı: ${code}`,
        });
        setDetailState("error");
      }
    });
    return () => controller.abort();
  }, [applicationId, client]);

  async function createApplication(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage(null);
    try {
      await client.createApplication({
        company_identifier: companyIdentifier,
        requested_services: services,
      });
      setCompanyIdentifier("");
      setMessage({
        en: "Application draft created.",
        tr: "Başvuru taslağı oluşturuldu.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Action failed: ${code}`,
        tr: `İşlem tamamlanamadı: ${code}`,
      });
    }
  }

  async function attachDocument(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setMessage(null);
    try {
      await client.addApplicationDocument(applicationId, {
        object_id: objectId,
        document_type: documentType,
      });
      setObjectId("");
      setMessage({
        en: "Document metadata attached to the application.",
        tr: "Belge metadata kaydı başvuruya bağlandı.",
      });
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to attach document: ${code}`,
        tr: `Belge bağlanamadı: ${code}`,
      });
    }
  }

  async function submit(application: Application) {
    setMessage(null);
    try {
      await client.submitApplication(application.id);
      setMessage({
        en: "Application submitted for review.",
        tr: "Başvuru incelemeye gönderildi.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to submit application: ${code}`,
        tr: `Başvuru gönderilemedi: ${code}`,
      });
    }
  }

  return (
    <div className="phase2-layout">
      {!canManage && (
        <p className="notice" role="status">
          {l(
            "Form actions are disabled because write permission or an in-memory CSRF context is unavailable.",
            "Yazma izni veya bellek içi CSRF context bulunmadığı için form işlemleri kapalı.",
          )}
        </p>
      )}
      <section className="phase2-card" aria-labelledby="application-create-title">
        <h2 id="application-create-title">
          {l("1. Company application", "1. Firma başvurusu")}
        </h2>
        <form className="phase2-form" onSubmit={createApplication}>
          <label>
            {l("Company ID / tax number", "Firma kimlik/vergi bilgisi")}
            <input
              autoComplete="off"
              maxLength={256}
              required
              value={companyIdentifier}
              onChange={(event) => setCompanyIdentifier(event.target.value)}
            />
          </label>
          <fieldset>
            <legend>{l("Requested services", "Talep edilen servisler")}</legend>
            <div className="choice-grid">
              {serviceOptions.map((service) => (
                <label key={service}>
                  <input
                    checked={services.includes(service)}
                    type="checkbox"
                    onChange={(event) => setServices((current) =>
                      event.target.checked
                        ? [...current, service]
                        : current.filter((item) => item !== service),
                    )}
                  />
                  {service.toUpperCase()}
                </label>
              ))}
            </div>
          </fieldset>
          <button className="primary-button" disabled={!canManage || services.length === 0}>
            {l("Create draft", "Taslak oluştur")}
          </button>
        </form>
      </section>

      <section className="phase2-card" aria-labelledby="application-document-title">
        <h2 id="application-document-title">
          {l("2. Attach document metadata", "2. Belge metadata bağlantısı")}
        </h2>
        <p>
          {l(
            "Only clean, available objects belonging to the same tenant can be attached.",
            "Yalnız aynı firmaya ait, taraması temiz ve kullanılabilir nesneler bağlanabilir.",
          )}
        </p>
        <form className="phase2-form" onSubmit={attachDocument}>
          <label>
            {l("Application", "Başvuru")}
            <select
              required
              value={applicationId}
              onChange={(event) => setApplicationId(event.target.value)}
            >
              <option value="">{l("Select an application", "Başvuru seçin")}</option>
              {items.map((application) => (
                <option key={application.id} value={application.id}>
                  {application.id.slice(0, 8)} — {application.status}
                </option>
              ))}
            </select>
          </label>
          <label>
            {l("Object UUID", "Nesne UUID")}
            <input
              inputMode="text"
              required
              value={objectId}
              onChange={(event) => setObjectId(event.target.value)}
            />
          </label>
          <label>
            {l("Document type", "Belge türü")}
            <select value={documentType} onChange={(event) => setDocumentType(event.target.value)}>
              {documentTypes.map((type) => <option key={type}>{type}</option>)}
            </select>
          </label>
          <button className="secondary-button" disabled={!canManage || applicationId === ""}>
            {l("Attach document", "Belgeyi bağla")}
          </button>
        </form>
      </section>

      <section className="phase2-card phase2-span" aria-labelledby="application-list-title">
        <div className="phase2-card-heading">
          <h2 id="application-list-title">{l("Applications", "Başvurular")}</h2>
          <button className="text-button" type="button" onClick={() => void load()}>
            {l("Refresh", "Yenile")}
          </button>
        </div>
        {state === "loading" && (
          <p role="status">{l("Loading applications...", "Başvurular yükleniyor…")}</p>
        )}
        {state === "error" && (
          <p role="alert">
            {l("Failed to load applications:", "Başvurular alınamadı:")} {messageText}
          </p>
        )}
        {state === "ready" && items.length === 0 && (
          <p className="phase2-empty">{l("No applications yet.", "Henüz başvuru yok.")}</p>
        )}
        {items.length > 0 && (
          <ul className="record-list">
            {items.map((application) => (
              <li key={application.id}>
                <div>
                  <strong>{application.id.slice(0, 8)}</strong>
                  <span>{application.requested_services.join(", ")}</span>
                </div>
                <span className={`status-pill status-${application.status}`}>
                  {application.status}
                </span>
                {(application.status === "draft" || application.status === "correction_required") && (
                  <button
                    className="text-button"
                    disabled={!canManage}
                    type="button"
                    onClick={() => void submit(application)}
                  >
                    {l("Submit for review", "İncelemeye gönder")}
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="phase2-card phase2-span" aria-labelledby="application-detail-title">
        <h2 id="application-detail-title">
          {l("Selected application & review history", "Seçili başvuru ve karar geçmişi")}
        </h2>
        {detailState === "idle" && (
          <p className="phase2-empty">
            {l("Select an application to view details.", "Detay için bir başvuru seçin.")}
          </p>
        )}
        {detailState === "loading" && (
          <p role="status">
            {l("Loading application details...", "Başvuru detayı yükleniyor…")}
          </p>
        )}
        {detailState === "error" && (
          <p role="alert">
            {l("Failed to load application details.", "Başvuru detayı alınamadı.")}
          </p>
        )}
        {detailState === "ready" && applicationDetail !== undefined && (
          <>
            <dl className="metric-grid">
              <div>
                <dt>{l("Status", "Durum")}</dt>
                <dd>{applicationDetail.status}</dd>
              </div>
              <div>
                <dt>{l("Risk score", "Risk skoru")}</dt>
                <dd>{applicationDetail.risk_score}</dd>
              </div>
              <div>
                <dt>{l("Services", "Servisler")}</dt>
                <dd>{applicationDetail.requested_services.join(", ")}</dd>
              </div>
            </dl>
            {reviews.length === 0 ? (
              <p className="phase2-empty">
                {l("No review decisions yet.", "Henüz inceleme kararı yok.")}
              </p>
            ) : (
              <ul className="record-list compact">
                {reviews.map((review) => (
                  <li key={review.id}>
                    <strong>{review.decision}</strong>
                    <span>{review.reason_code}</span>
                    <code>{review.policy_version}</code>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </section>
      {messageText !== "" && <p className="phase2-message" role="status">{messageText}</p>}
    </div>
  );
}
