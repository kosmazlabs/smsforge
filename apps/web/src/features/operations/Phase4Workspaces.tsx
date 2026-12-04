import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";

import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import {
  CAMPAIGN_STATES,
  ContractApiError,
  SUPPRESSION_SOURCES,
  type CampaignProjection,
  type CampaignSnapshotExpansion,
  type CampaignSnapshot,
  type CampaignState,
  type ConsentProjection,
  type ContractClient,
  type MessageClass,
  type SegmentProjection,
  type SegmentRule,
  type Suppression,
  type SuppressionSource,
  type TemplateProjection,
} from "./contract-client";

type LoadStatus = "loading" | "ready" | "error";

interface PageState<T> {
  readonly status: LoadStatus;
  readonly items: readonly T[];
  readonly nextCursor?: string;
  readonly code?: string;
}

type TemplateDetailState =
  | { readonly status: "idle" }
  | { readonly status: "loading"; readonly id: string }
  | { readonly status: "ready"; readonly id: string; readonly item: TemplateProjection }
  | { readonly status: "error"; readonly id: string; readonly code: string };

interface ActionNotice {
  readonly en: string;
  readonly tr: string;
  readonly isError: boolean;
}

export function TemplatesWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [cursor, setCursor] = useState<string | undefined>();
  const [page, setPage] = useState<PageState<TemplateProjection>>({ status: "loading", items: [] });
  const [selectedId, setSelectedId] = useState<string | undefined>();
  const [detail, setDetail] = useState<TemplateDetailState>({ status: "idle" });
  const [detailRevision, setDetailRevision] = useState(0);
  const [brandId, setBrandId] = useState("");
  const [name, setName] = useState("");
  const [messageClass, setMessageClass] = useState<MessageClass>("transactional");
  const [body, setBody] = useState("");
  const [variableSchema, setVariableSchema] = useState("{}");
  const [policyVersion, setPolicyVersion] = useState("");
  const [reasonCode, setReasonCode] = useState("content_review");
  const [reasonText, setReasonText] = useState("");
  const [decision, setDecision] = useState<"approve" | "reject">("approve");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("templates.manage");
  const canApprove = client.canMutate("templates.approve");
  const selected = detail.status === "ready" && detail.id === selectedId
    ? detail.item
    : undefined;

  const load = useCallback((signal?: AbortSignal) => {
    setPage({ status: "loading", items: [] });
    return client.listTemplates({ limit: 50, ...(cursor === undefined ? {} : { cursor }) }, signal)
      .then((result) => {
        setPage({
          status: "ready",
          items: result.items,
          ...(result.next_cursor === undefined ? {} : { nextCursor: result.next_cursor }),
        });
      })
      .catch((error: unknown) => {
        if (!signal?.aborted) setPage({ status: "error", items: [], code: errorCode(error) });
      });
  }, [client, cursor]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  useEffect(() => {
    if (selectedId === undefined) {
      setDetail({ status: "idle" });
      return;
    }
    const controller = new AbortController();
    const requestedId = selectedId;
    setDetail({ status: "loading", id: requestedId });
    void client.getTemplate(requestedId, controller.signal)
      .then((item) => {
        if (!controller.signal.aborted) {
          setDetail({ status: "ready", id: requestedId, item });
        }
      })
      .catch((error: unknown) => {
        if (!controller.signal.aborted) {
          setDetail({ status: "error", id: requestedId, code: errorCode(error) });
        }
      });
    return () => controller.abort();
  }, [client, detailRevision, selectedId]);

  function refreshDetail() {
    setDetailRevision((revision) => revision + 1);
  }

  async function createTemplate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage) return;
    setBusy(true);
    setMessage(undefined);
    try {
      const created = await client.createTemplate({ brand_id: brandId, name, message_class: messageClass });
      setSelectedId(created.id);
      setBrandId("");
      setName("");
      setMessage({ en: "Template draft created.", tr: "Şablon taslağı oluşturuldu.", isError: false });
      await load();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to create template: ${code}`, tr: `Şablon oluşturulamadı: ${code}`, isError: true });
    } finally {
      setBusy(false);
    }
  }

  async function createVersion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage || selected === undefined || selected.status === "archived") return;
    setBusy(true);
    setMessage(undefined);
    try {
      const parsed: unknown = JSON.parse(variableSchema);
      if (!isJSONObject(parsed)) throw new Error("invalid_schema");
      await client.createTemplateVersion(selected.id, {
        body,
        variable_schema: parsed,
        policy_version: policyVersion,
      });
      setBody("");
      setMessage({
        en: "Immutable template version created with protected content.",
        tr: "Şablon içeriği korumaya alınarak immutable sürüm oluşturuldu.",
        isError: false,
      });
      await load();
      refreshDetail();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to create version: ${code}`, tr: `Sürüm oluşturulamadı: ${code}`, isError: true });
    } finally {
      setBusy(false);
    }
  }

  async function submitReview() {
    if (!canManage || selected?.version === undefined || selected.version.review_status !== "draft") return;
    setBusy(true);
    setMessage(undefined);
    try {
      await client.submitTemplateReview(selected.id, selected.version.id, {
        reason_code: reasonCode,
        reason_text: reasonText,
        policy_version: policyVersion,
      });
      setMessage({
        en: "Template version submitted for independent review.",
        tr: "Şablon sürümü bağımsız incelemeye gönderildi.",
        isError: false,
      });
      await load();
      refreshDetail();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to submit for review: ${code}`, tr: `İnceleme başlatılamadı: ${code}`, isError: true });
    } finally {
      setBusy(false);
    }
  }

  async function decideReview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canApprove || selected?.version === undefined || selected.version.review_status !== "submit") return;
    setBusy(true);
    setMessage(undefined);
    try {
      await client.decideTemplateVersion(selected.id, selected.version.id, {
        decision,
        reason_code: reasonCode,
        reason_text: reasonText,
        policy_version: policyVersion,
      });
      setMessage(decision === "approve"
        ? { en: "Template version approved.", tr: "Şablon sürümü onaylandı.", isError: false }
        : { en: "Template version rejected.", tr: "Şablon sürümü reddedildi.", isError: false });
      await load();
      refreshDetail();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to apply decision: ${code}`, tr: `Karar uygulanamadı: ${code}`, isError: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <section className="operations-card" aria-labelledby="template-create-title">
        <h2 id="template-create-title">{l("New template", "Yeni şablon")}</h2>
        <PermissionNote allowed={canManage} permission="templates.manage" />
        <form className="operations-form" onSubmit={createTemplate}>
          <label htmlFor="template-brand">{l("Brand ID", "Marka kimliği")}
            <input id="template-brand" required pattern={UUID_INPUT_PATTERN} value={brandId} onChange={(event) => setBrandId(event.target.value)} />
          </label>
          <label htmlFor="template-name">{l("Template name", "Şablon adı")}
            <input id="template-name" required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} />
          </label>
          <label htmlFor="template-class">{l("Message class", "Mesaj sınıfı")}
            <select id="template-class" value={messageClass} onChange={(event) => setMessageClass(event.target.value as MessageClass)}>
              <option value="transactional">{l("Transactional", "İşlemsel")}</option>
              <option value="informational">{l("Informational", "Bilgilendirme")}</option>
              <option value="commercial">{l("Commercial", "Ticari")}</option>
              <option value="otp">OTP</option>
            </select>
          </label>
          <button className="primary-button" disabled={!canManage || busy}>{l("Create draft", "Taslak oluştur")}</button>
        </form>
      </section>

      <section className="operations-card" aria-labelledby="template-version-title">
        <h2 id="template-version-title">{l("Content version", "İçerik sürümü")}</h2>
        <p className="field-help">{l("Content is protected by the API and is never returned in list or detail responses.", "İçerik API tarafından korunur; liste ve ayrıntı yanıtlarında geri dönmez.")}</p>
        <PermissionNote allowed={canManage} permission="templates.manage" />
        {selectedId === undefined ? <WorkspaceState state="empty" detail={l("Select a template from the list first.", "Önce listeden bir şablon seçin.")} />
          : detail.status === "loading" ? <WorkspaceState state="loading" detail={l("Verifying live details for the selected template…", "Seçili şablonun güncel ayrıntısı doğrulanıyor…")} />
            : detail.status === "error" ? <WorkspaceState state="error" detail={l(`Unable to load details; mutations disabled. Error code: ${detail.code}`, `Ayrıntı alınamadı; mutation kapalı. Hata kodu: ${detail.code}`)} />
              : selected === undefined ? <WorkspaceState state="error" detail={l("Detail identity could not be verified; mutations disabled.", "Ayrıntı kimliği doğrulanamadı; mutation kapalı.")} /> : (
          <form className="operations-form" onSubmit={createVersion}>
            <p>{l("Selected template:", "Seçili şablon:")} <strong>{selected.name}</strong></p>
            <label htmlFor="template-body">{l("Template body", "Şablon metni")}
              <textarea id="template-body" required maxLength={4096} value={body} onChange={(event) => setBody(event.target.value)} />
            </label>
            <label htmlFor="template-schema">{l("Variable schema (JSON object)", "Değişken şeması (JSON nesnesi)")}
              <textarea id="template-schema" required spellCheck={false} value={variableSchema} onChange={(event) => setVariableSchema(event.target.value)} />
            </label>
            <label htmlFor="template-policy">{l("Policy version", "Politika sürümü")}
              <input id="template-policy" required maxLength={128} value={policyVersion} onChange={(event) => setPolicyVersion(event.target.value)} />
            </label>
            <button className="primary-button" disabled={!canManage || busy || selected.status === "archived"}>{l("Create immutable version", "Immutable sürüm oluştur")}</button>
          </form>
        )}
      </section>

      <section className="operations-card operations-full" aria-labelledby="template-list-title">
        <div className="operations-card-heading">
          <h2 id="template-list-title">{l("Templates", "Şablonlar")}</h2>
          <button className="text-button" type="button" disabled={page.status === "loading"} onClick={() => void load()}>{l("Refresh", "Yenile")}</button>
        </div>
        <PageBody state={page.status} code={page.code} empty={page.items.length === 0}>
          <div className="table-scroll" tabIndex={0} aria-label={l("Template results", "Şablon sonuçları")}>
            <table>
              <thead><tr><th scope="col">{l("Name", "Ad")}</th><th scope="col">{l("Class", "Sınıf")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Version", "Sürüm")}</th><th scope="col">{l("Updated", "Güncelleme")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead>
              <tbody>{page.items.map((item) => (
                <tr key={item.id} className={item.id === selectedId ? "is-selected" : undefined}>
                  <td>{item.name}</td><td>{item.message_class}</td><td><span className="status-pill">{item.status}</span></td>
                  <td>{item.current_version}</td><td>{formatDateTime(item.updated_at, locale)}</td>
                  <td><button className="text-button" type="button" aria-pressed={item.id === selectedId} onClick={() => setSelectedId(item.id)}>{l("Select", "Seç")}</button></td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </PageBody>
        <CursorControls cursor={cursor} nextCursor={page.nextCursor} busy={page.status === "loading"} onFirst={() => setCursor(undefined)} onNext={setCursor} />
      </section>

      <section className="operations-card operations-full" aria-labelledby="template-detail-title">
        <div className="operations-card-heading">
          <h2 id="template-detail-title">{l("Selected template details", "Seçili şablon ayrıntısı")}</h2>
          <button className="text-button" type="button" disabled={selectedId === undefined || detail.status === "loading"} onClick={refreshDetail}>{l("Refresh details", "Ayrıntıyı yenile")}</button>
        </div>
        {selectedId === undefined || detail.status === "idle"
          ? <WorkspaceState state="empty" detail={l("Select a template from the list to view live details.", "Canlı ayrıntıyı görmek için listeden bir şablon seçin.")} />
          : detail.status === "loading"
            ? <WorkspaceState state="loading" detail={l("Loading live details for the selected template from secure source…", "Seçili şablonun güncel ayrıntısı güvenli kaynaktan alınıyor…")} />
            : detail.status === "error"
              ? <WorkspaceState state="error" detail={l(`Unable to load template details. Error code: ${detail.code}`, `Şablon ayrıntısı alınamadı. Hata kodu: ${detail.code}`)} />
              : <dl className="metric-grid phase4-metrics">
                <div><dt>{l("Template", "Şablon")}</dt><dd>{detail.item.name}</dd></div>
                <div><dt>{l("Status", "Durum")}</dt><dd><span className="status-pill">{detail.item.status}</span></dd></div>
                <div><dt>{l("Message class", "Mesaj sınıfı")}</dt><dd>{detail.item.message_class}</dd></div>
                <div><dt>{l("Current version", "Güncel sürüm")}</dt><dd>{detail.item.current_version}</dd></div>
                <div><dt>{l("Review", "İnceleme")}</dt><dd>{detail.item.version?.review_status ?? l("No version", "Sürüm yok")}</dd></div>
                <div><dt>{l("Policy", "Politika")}</dt><dd>{detail.item.version?.policy_version ?? "—"}</dd></div>
                <div><dt>{l("Updated", "Güncelleme")}</dt><dd>{formatDateTime(detail.item.updated_at, locale)}</dd></div>
              </dl>}
      </section>

      <section className="operations-card operations-full" aria-labelledby="template-review-title">
        <h2 id="template-review-title">{l("Four-eyes review", "Dört-göz incelemesi")}</h2>
        <p className="field-help">
          {locale === "tr" ? (
            <>İncelemeye gönderme yönetim, karar verme ise ayrı <code>templates.approve</code> izni, güncel step-up ve yazardan bağımsız bir inceleyici gerektirir.</>
          ) : (
            <>Submitting for review requires management permission; making a decision requires separate <code>templates.approve</code> permission, fresh step-up authentication, and an independent reviewer distinct from the author.</>
          )}
        </p>
        {selectedId !== undefined && detail.status === "loading"
          ? <WorkspaceState state="loading" detail={l("Verifying review status from live details…", "İnceleme durumu canlı ayrıntıdan doğrulanıyor…")} />
          : selectedId !== undefined && detail.status === "error"
            ? <WorkspaceState state="error" detail={l(`Unable to load review status; mutations disabled. Error code: ${detail.code}`, `İnceleme durumu alınamadı; mutation kapalı. Hata kodu: ${detail.code}`)} />
            : selected?.version === undefined ? <WorkspaceState state="empty" detail={l("Select a template with an active version to review.", "İncelenecek güncel sürümü olan bir şablon seçin.")} /> : (
          <form className="operations-form review-form" onSubmit={decideReview}>
            <p>{l("Live review status:", "Canlı inceleme durumu:")} <strong>{selected.version.review_status}</strong></p>
            <label htmlFor="template-reason-code">{l("Reason code", "Gerekçe kodu")}
              <input id="template-reason-code" required pattern="[a-z][a-z0-9_]{1,62}" maxLength={63} value={reasonCode} onChange={(event) => setReasonCode(event.target.value)} />
            </label>
            <label htmlFor="template-review-policy">{l("Policy version", "Politika sürümü")}
              <input id="template-review-policy" required maxLength={128} value={policyVersion} onChange={(event) => setPolicyVersion(event.target.value)} />
            </label>
            <label htmlFor="template-reason-text">{l("Reason description", "Gerekçe açıklaması")}
              <textarea id="template-reason-text" required maxLength={1000} value={reasonText} onChange={(event) => setReasonText(event.target.value)} />
            </label>
            <div className="operations-submit">
              <button className="secondary-button" type="button" disabled={!canManage || busy || selected.version.review_status !== "draft"} onClick={() => void submitReview()}>{l("Submit for review", "İncelemeye gönder")}</button>
              <label htmlFor="template-decision">{l("Independent decision", "Bağımsız karar")}
                <select id="template-decision" value={decision} onChange={(event) => setDecision(event.target.value as "approve" | "reject")}>
                  <option value="approve">{l("Approve", "Onayla")}</option><option value="reject">{l("Reject", "Reddet")}</option>
                </select>
              </label>
              <button className="primary-button" disabled={!canApprove || busy || selected.version.review_status !== "submit"}>{l("Apply decision", "Kararı uygula")}</button>
            </div>
          </form>
        )}
      </section>
      <ActionMessage message={message} />
    </>
  );
}

export function SegmentsWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const [cursor, setCursor] = useState<string | undefined>();
  const [page, setPage] = useState<PageState<SegmentProjection>>({ status: "loading", items: [] });
  const [selectedId, setSelectedId] = useState<string | undefined>();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [ruleJSON, setRuleJSON] = useState('{"op":"exists","field":"contact_id"}');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("segments.manage");
  const canEstimate = client.canMutate("segments.read");
  const selected = page.items.find((item) => item.id === selectedId);

  const load = useCallback((signal?: AbortSignal) => {
    setPage({ status: "loading", items: [] });
    return client.listSegments({ limit: 50, ...(cursor === undefined ? {} : { cursor }) }, signal)
      .then((result) => setPage({
        status: "ready", items: result.items,
        ...(result.next_cursor === undefined ? {} : { nextCursor: result.next_cursor }),
      }))
      .catch((error: unknown) => {
        if (!signal?.aborted) setPage({ status: "error", items: [], code: errorCode(error) });
      });
  }, [client, cursor]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  async function createSegment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setMessage(undefined);
    try {
      const created = await client.createSegment({ name, ...(description === "" ? {} : { description }) });
      setSelectedId(created.id);
      setName(""); setDescription("");
      setMessage({ en: "Segment container created.", tr: "Segment kapsayıcısı oluşturuldu.", isError: false });
      await load();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to create segment: ${code}`, tr: `Segment oluşturulamadı: ${code}`, isError: true });
    } finally { setBusy(false); }
  }

  async function createVersion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (selected === undefined) return;
    setBusy(true); setMessage(undefined);
    try {
      const rule = JSON.parse(ruleJSON) as unknown;
      await client.createSegmentVersion(selected.id, { rule: rule as SegmentRule });
      setMessage({
        en: "Bounded segment rule saved as an immutable version.",
        tr: "Sınırlandırılmış segment kuralı immutable sürüm olarak kaydedildi.",
        isError: false,
      });
      await load();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to create rule version: ${code}`, tr: `Kural sürümü oluşturulamadı: ${code}`, isError: true });
    } finally { setBusy(false); }
  }

  async function estimate() {
    if (selected === undefined) return;
    setBusy(true); setMessage(undefined);
    try {
      const result = await client.estimateSegment(selected.id);
      setMessage({
        en: `Live segment estimate: ${result.estimated_count} contacts (version ${result.version}).`,
        tr: `Gerçek segment tahmini: ${result.estimated_count} kişi (sürüm ${result.version}).`,
        isError: false,
      });
      await load();
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to run estimate: ${code}`, tr: `Tahmin çalıştırılamadı: ${code}`, isError: true });
    } finally { setBusy(false); }
  }

  return (
    <>
      <section className="operations-card" aria-labelledby="segment-create-title">
        <h2 id="segment-create-title">{l("New segment", "Yeni segment")}</h2>
        <PermissionNote allowed={canManage} permission="segments.manage" />
        <form className="operations-form" onSubmit={createSegment}>
          <label htmlFor="segment-name">{l("Segment name", "Segment adı")}
            <input id="segment-name" required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} />
          </label>
          <label htmlFor="segment-description">{l("Description", "Açıklama")}
            <textarea id="segment-description" maxLength={1000} value={description} onChange={(event) => setDescription(event.target.value)} />
          </label>
          <button className="primary-button" disabled={!canManage || busy}>{l("Create segment", "Segment oluştur")}</button>
        </form>
      </section>
      <section className="operations-card" aria-labelledby="segment-rule-title">
        <h2 id="segment-rule-title">{l("Rule version", "Kural sürümü")}</h2>
        {selected === undefined ? <WorkspaceState state="empty" detail={l("Select a segment from the list first.", "Önce listeden bir segment seçin.")} /> : (
          <form className="operations-form" onSubmit={createVersion}>
            <p>{l("Selected segment:", "Seçili segment:")} <strong>{selected.name}</strong></p>
            <label htmlFor="segment-rule">{l("Rule AST (JSON)", "Kural AST (JSON)")}
              <textarea id="segment-rule" required spellCheck={false} value={ruleJSON} onChange={(event) => setRuleJSON(event.target.value)} />
            </label>
            <p className="field-help">{l("Maximum depth of 8 levels and 128 nodes; fields must be allowed by the contract.", "En fazla 8 seviye ve 128 düğüm; alanlar yalnız sözleşmedeki izinli alanlardır.")}</p>
            <div className="operations-submit">
              <button className="primary-button" disabled={!canManage || busy}>{l("Create version", "Sürüm oluştur")}</button>
              <button className="secondary-button" type="button" disabled={!canEstimate || busy || selected.current_version === 0} onClick={() => void estimate()}>{l("Run live estimate", "Gerçek tahmini çalıştır")}</button>
            </div>
          </form>
        )}
      </section>
      <section className="operations-card operations-full" aria-labelledby="segment-list-title">
        <div className="operations-card-heading"><h2 id="segment-list-title">{l("Segments", "Segmentler")}</h2><button className="text-button" type="button" onClick={() => void load()}>{l("Refresh", "Yenile")}</button></div>
        <PageBody state={page.status} code={page.code} empty={page.items.length === 0}>
          <div className="table-scroll" tabIndex={0} aria-label={l("Segment results", "Segment sonuçları")}>
            <table><thead><tr><th scope="col">{l("Name", "Ad")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Version", "Sürüm")}</th><th scope="col">{l("Estimate", "Tahmin")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead>
              <tbody>{page.items.map((item) => <tr key={item.id} className={item.id === selectedId ? "is-selected" : undefined}>
                <td>{item.name}</td><td><span className="status-pill">{item.status}</span></td><td>{item.current_version}</td>
                <td>{item.version?.estimated_count ?? "—"}</td>
                <td><button className="text-button" type="button" aria-pressed={item.id === selectedId} onClick={() => setSelectedId(item.id)}>{l("Select", "Seç")}</button></td>
              </tr>)}</tbody>
            </table>
          </div>
        </PageBody>
        <CursorControls cursor={cursor} nextCursor={page.nextCursor} busy={page.status === "loading"} onFirst={() => setCursor(undefined)} onNext={setCursor} />
      </section>
      <ActionMessage message={message} />
    </>
  );
}

export function CampaignsWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawState = searchParams.get("state") ?? "";
  const cursor = searchParams.get("cursor") ?? undefined;
  const selectedState = CAMPAIGN_STATES.includes(rawState as CampaignState)
    ? rawState as CampaignState
    : undefined;
  const [filterState, setFilterState] = useState(rawState);
  const [page, setPage] = useState<PageState<CampaignProjection>>({ status: "loading", items: [] });

  useEffect(() => {
    const controller = new AbortController();
    setPage({ status: "loading", items: [] });
    client.listCampaigns({
      limit: 50,
      ...(selectedState === undefined ? {} : { state: selectedState }),
      ...(cursor === undefined ? {} : { cursor }),
    }, controller.signal)
      .then((result) => setPage({
        status: "ready", items: result.items,
        ...(result.next_cursor === undefined ? {} : { nextCursor: result.next_cursor }),
      }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setPage({ status: "error", items: [], code: errorCode(error) });
      });
    return () => controller.abort();
  }, [client, cursor, selectedState]);

  function applyFilter(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const next = new URLSearchParams();
    if (CAMPAIGN_STATES.includes(filterState as CampaignState)) next.set("state", filterState);
    setSearchParams(next, { replace: true });
  }

  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="campaign-filter-title">
        <div className="operations-card-heading"><h2 id="campaign-filter-title">{l("Campaign filters", "Kampanya filtreleri")}</h2><Link className="primary-button button-link" to="/campaigns/new">{l("New campaign", "Yeni kampanya")}</Link></div>
        <form className="filter-grid" onSubmit={applyFilter}>
          <label htmlFor="campaign-state-filter">{l("Campaign state", "Kampanya durumu")}
            <select id="campaign-state-filter" value={filterState} onChange={(event) => setFilterState(event.target.value)}>
              <option value="">{l("All", "Tümü")}</option>
              {CAMPAIGN_STATES.map((state) => <option key={state} value={state}>{state}</option>)}
            </select>
          </label>
          <button className="secondary-button">{l("Apply filter", "Filtreyi uygula")}</button>
        </form>
      </section>
      <section className="operations-card operations-full" aria-labelledby="campaign-list-title">
        <h2 id="campaign-list-title">{l("Campaigns", "Kampanyalar")}</h2>
        <PageBody state={page.status} code={page.code} empty={page.items.length === 0}>
          <div className="table-scroll" tabIndex={0} aria-label={l("Campaign results", "Kampanya sonuçları")}>
            <table><thead><tr><th scope="col">{l("Campaign", "Kampanya")}</th><th scope="col">{l("Class", "Sınıf")}</th><th scope="col">{l("State", "Durum")}</th><th scope="col">TPS</th><th scope="col">{l("Version", "Sürüm")}</th><th scope="col">{l("Updated", "Güncelleme")}</th></tr></thead>
              <tbody>{page.items.map((campaign) => <tr key={campaign.id}>
                <td><Link className="text-link" to={`/campaigns/${encodeURIComponent(campaign.id)}`}>{campaign.name}</Link></td>
                <td>{campaign.message_class}</td><td><span className="status-pill">{campaign.state}</span></td>
                <td>{campaign.requested_rate_tps}</td><td>{campaign.version}</td><td>{formatDateTime(campaign.updated_at, locale)}</td>
              </tr>)}</tbody>
            </table>
          </div>
        </PageBody>
        <CursorControls
          cursor={cursor}
          nextCursor={page.nextCursor}
          busy={page.status === "loading"}
          onFirst={() => setSearchParams(selectedState === undefined ? {} : { state: selectedState }, { replace: true })}
          onNext={(nextCursor) => setSearchParams({ ...(selectedState === undefined ? {} : { state: selectedState }), cursor: nextCursor })}
        />
      </section>
    </>
  );
}

export function CampaignNewWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const navigate = useNavigate();
  const [brandId, setBrandId] = useState("");
  const [headerId, setHeaderId] = useState("");
  const [templateVersionId, setTemplateVersionId] = useState("");
  const [authorizationSessionId, setAuthorizationSessionId] = useState("");
  const [name, setName] = useState("");
  const [rate, setRate] = useState("100");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("campaigns.manage");

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setMessage(undefined);
    try {
      const created = await client.createCampaign({
        brand_id: brandId,
        sender_header_id: headerId,
        template_version_id: templateVersionId,
        authorization_session_id: authorizationSessionId,
        name,
        requested_rate_tps: Number(rate),
      });
      navigate(`/campaigns/${encodeURIComponent(created.id)}`, { replace: true });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Failed to create campaign: ${code}`, tr: `Kampanya oluşturulamadı: ${code}`, isError: true });
    } finally { setBusy(false); }
  }

  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="campaign-create-title">
        <h2 id="campaign-create-title">{l("Gated campaign draft", "Gated kampanya taslağı")}</h2>
        <PermissionNote allowed={canManage} permission="campaigns.manage" />
        <p className="field-help">{l("Brand, sender header, approved template version, and active authorization session are re-verified server-side.", "Marka, başlık, onaylı şablon sürümü ve güncel yetkilendirme oturumu sunucuda yeniden doğrulanır.")}</p>
        <form className="operations-form phase4-wide-form" onSubmit={create}>
          <label htmlFor="campaign-brand">{l("Brand ID", "Marka kimliği")}<input id="campaign-brand" required pattern={UUID_INPUT_PATTERN} value={brandId} onChange={(event) => setBrandId(event.target.value)} /></label>
          <label htmlFor="campaign-header">{l("Sender header ID", "Gönderici başlık kimliği")}<input id="campaign-header" required pattern={UUID_INPUT_PATTERN} value={headerId} onChange={(event) => setHeaderId(event.target.value)} /></label>
          <label htmlFor="campaign-template-version">{l("Approved template version ID", "Onaylı şablon sürüm kimliği")}<input id="campaign-template-version" required pattern={UUID_INPUT_PATTERN} value={templateVersionId} onChange={(event) => setTemplateVersionId(event.target.value)} /></label>
          <label htmlFor="campaign-auth-session">{l("Authorization session ID", "Yetkilendirme oturumu kimliği")}<input id="campaign-auth-session" required pattern={UUID_INPUT_PATTERN} value={authorizationSessionId} onChange={(event) => setAuthorizationSessionId(event.target.value)} /></label>
          <label htmlFor="campaign-name">{l("Campaign name", "Kampanya adı")}<input id="campaign-name" required maxLength={200} value={name} onChange={(event) => setName(event.target.value)} /></label>
          <label htmlFor="campaign-rate">{l("Requested rate (TPS)", "İstenen hız (TPS)")}<input id="campaign-rate" required type="number" min="1" max="8000" step="1" value={rate} onChange={(event) => setRate(event.target.value)} /></label>
          <div className="operations-submit phase4-form-span">
            <Link className="secondary-button button-link" to="/campaigns">{l("Cancel", "Vazgeç")}</Link>
            <button className="primary-button" disabled={!canManage || busy}>{l("Create draft", "Taslağı oluştur")}</button>
          </div>
        </form>
      </section>
      <ActionMessage message={message} />
    </>
  );
}

interface CampaignDetailState {
  readonly status: LoadStatus;
  readonly campaign?: CampaignProjection;
  readonly snapshotStatus: LoadStatus | "empty";
  readonly snapshot?: CampaignSnapshot;
  readonly expansionStatus: LoadStatus | "empty";
  readonly expansion?: CampaignSnapshotExpansion;
  readonly code?: string;
  readonly snapshotCode?: string;
  readonly expansionCode?: string;
}

interface PendingExpansionEnqueue {
  readonly campaignId: string;
  readonly segmentVersionId: string;
  readonly expectedVersion: number;
  readonly key: string;
}

interface PendingExpansionCancel {
  readonly campaignId: string;
  readonly expansionId: string;
  readonly reasonCode: string;
  readonly key: string;
}

const EXPANSION_ACTIVE_STATUSES: readonly CampaignSnapshotExpansion["status"][] = [
  "queued", "running", "cancel_requested",
];
const EXPANSION_TERMINAL_STATUSES: readonly CampaignSnapshotExpansion["status"][] = [
  "cancelled", "completed", "failed",
];
const EXPANSION_POLL_INITIAL_MS = 2_000;
const EXPANSION_POLL_MAX_MS = 15_000;
const EXPANSION_POLL_MAX_ATTEMPTS = 30;

export function CampaignDetailWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const { id = "" } = useParams();
  const [detail, setDetail] = useState<CampaignDetailState>({
    status: "loading", snapshotStatus: "loading", expansionStatus: "loading",
  });
  const [reasonCode, setReasonCode] = useState("operator_request");
  const [policyVersion, setPolicyVersion] = useState("");
  const [reasonText, setReasonText] = useState("");
  const [scheduledAt, setScheduledAt] = useState("");
  const [windowStart, setWindowStart] = useState("09:00");
  const [windowEnd, setWindowEnd] = useState("20:00");
  const [segmentVersionId, setSegmentVersionId] = useState("");
  const [expansionSegmentVersionId, setExpansionSegmentVersionId] = useState("");
  const [expansionCancelReason, setExpansionCancelReason] = useState("operator_cancel");
  const [recipient, setRecipient] = useState("");
  const [busy, setBusy] = useState(false);
  const [expansionBusy, setExpansionBusy] = useState(false);
  const [expansionPolling, setExpansionPolling] = useState(false);
  const expansionMutationPending = useRef(false);
  const pendingExpansionEnqueue = useRef<PendingExpansionEnqueue | undefined>(undefined);
  const pendingExpansionCancel = useRef<PendingExpansionCancel | undefined>(undefined);
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("campaigns.manage");
  const canApprove = client.canMutate("campaigns.approve");
  const canTest = client.canMutate("campaigns.test_send");

  const reconcileExpansion = useCallback((expansion: CampaignSnapshotExpansion) => {
    const enqueue = pendingExpansionEnqueue.current;
    if (
      enqueue !== undefined && enqueue.campaignId === expansion.campaign_id &&
      enqueue.segmentVersionId === expansion.segment_version_id
    ) pendingExpansionEnqueue.current = undefined;
    const cancel = pendingExpansionCancel.current;
    if (
      cancel !== undefined && cancel.campaignId === expansion.campaign_id &&
      cancel.expansionId === expansion.id &&
      (["cancel_requested", ...EXPANSION_TERMINAL_STATUSES] as readonly string[]).includes(expansion.status)
    ) pendingExpansionCancel.current = undefined;
  }, []);

  const load = useCallback((signal?: AbortSignal) => {
    setDetail({ status: "loading", snapshotStatus: "loading", expansionStatus: "loading" });
    return Promise.allSettled([
      client.getCampaign(id, signal),
      client.getCampaignSnapshot(id, signal),
      client.getCampaignSnapshotExpansion(id, signal),
    ]).then(([campaignResult, snapshotResult, expansionResult]) => {
      if (signal?.aborted) return;
      if (campaignResult.status === "rejected") {
        setDetail({
          status: "error", snapshotStatus: "empty", expansionStatus: "empty",
          code: errorCode(campaignResult.reason),
        });
        return;
      }
      const notFinalized = snapshotResult.status === "rejected" &&
        snapshotResult.reason instanceof ContractApiError && snapshotResult.reason.status === 404;
      const noExpansion = expansionResult.status === "rejected" &&
        expansionResult.reason instanceof ContractApiError && expansionResult.reason.status === 404;
      if (expansionResult.status === "fulfilled") reconcileExpansion(expansionResult.value);
      setDetail({
        status: "ready",
        campaign: campaignResult.value,
        snapshotStatus: snapshotResult.status === "fulfilled" ? "ready" : notFinalized ? "empty" : "error",
        expansionStatus: expansionResult.status === "fulfilled" ? "ready" : noExpansion ? "empty" : "error",
        ...(snapshotResult.status === "fulfilled"
          ? { snapshot: snapshotResult.value }
          : notFinalized ? {} : { snapshotCode: errorCode(snapshotResult.reason) }),
        ...(expansionResult.status === "fulfilled"
          ? { expansion: expansionResult.value }
          : noExpansion ? {} : { expansionCode: errorCode(expansionResult.reason) }),
      });
    });
  }, [client, id, reconcileExpansion]);

  useEffect(() => {
    const controller = new AbortController();
    void load(controller.signal);
    return () => controller.abort();
  }, [load]);

  const pollableExpansionId = !expansionBusy && detail.expansionStatus === "ready" && detail.expansion !== undefined &&
    EXPANSION_ACTIVE_STATUSES.includes(detail.expansion.status) ? detail.expansion.id : undefined;

  useEffect(() => {
    if (pollableExpansionId === undefined) return;
    const controller = new AbortController();
    let disposed = false;
    let completedPolls = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const poll = async () => {
      setExpansionPolling(true);
      try {
        const expansion = await client.getCampaignSnapshotExpansion(id, controller.signal);
        if (disposed) return;
        if (expansion.id !== pollableExpansionId) throw new ContractApiError(502);
        reconcileExpansion(expansion);
        setDetail((current) => current.expansion?.id === pollableExpansionId
          ? { ...current, expansionStatus: "ready", expansion } : current);
        if (EXPANSION_TERMINAL_STATUSES.includes(expansion.status)) return;
        completedPolls += 1;
        if (completedPolls >= EXPANSION_POLL_MAX_ATTEMPTS) {
          setDetail((current) => current.expansion?.id === pollableExpansionId
            ? { ...current, expansionStatus: "error", expansionCode: "poll_exhausted" } : current);
          return;
        }
        const delay = Math.min(
          EXPANSION_POLL_INITIAL_MS * (2 ** completedPolls), EXPANSION_POLL_MAX_MS,
        );
        timer = globalThis.setTimeout(() => { void poll(); }, delay);
      } catch (error: unknown) {
        if (disposed || controller.signal.aborted) return;
        setDetail((current) => current.expansion?.id === pollableExpansionId
          ? { ...current, expansionStatus: "error", expansionCode: errorCode(error) } : current);
      } finally {
        if (!disposed) setExpansionPolling(false);
      }
    };
    timer = globalThis.setTimeout(() => { void poll(); }, EXPANSION_POLL_INITIAL_MS);
    return () => {
      disposed = true;
      if (timer !== undefined) globalThis.clearTimeout(timer);
      controller.abort();
    };
  }, [client, id, pollableExpansionId, reconcileExpansion]);

  async function mutate(
    notice: { readonly en: string; readonly tr: string },
    operation: () => Promise<CampaignProjection>,
  ) {
    if (expansionMutationPending.current) return;
    setBusy(true); setMessage(undefined);
    try {
      const campaign = await operation();
      setDetail((current) => ({ ...current, status: "ready", campaign }));
      setMessage({ ...notice, isError: false });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({ en: `Operation failed: ${code}`, tr: `İşlem uygulanamadı: ${code}`, isError: true });
    } finally { setBusy(false); }
  }

  const campaign = detail.campaign;
  if (detail.status === "loading") return <WorkspaceState state="loading" />;
  if (detail.status === "error" || campaign === undefined) {
    const code = detail.code ?? "campaign_unavailable";
    return <WorkspaceState state="error" detail={l(`Error code: ${code}`, `Hata kodu: ${code}`)} />;
  }
  const activeCampaign: CampaignProjection = campaign;
  const terminal = ["completed", "cancelled", "failed"].includes(campaign.state);

  async function submitReview() {
    await mutate(
      { en: "Campaign submitted for independent review.", tr: "Kampanya bağımsız incelemeye gönderildi." },
      () => client.submitCampaignReview(activeCampaign.id, {
        expected_version: activeCampaign.version, reason_code: reasonCode, policy_version: policyVersion,
      }),
    );
  }

  async function finalizeSnapshot(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (expansionMutationPending.current) return;
    setBusy(true); setMessage(undefined);
    try {
      const snapshot = await client.finalizeCampaignSnapshot(activeCampaign.id, {
        segment_version_id: segmentVersionId,
        expected_version: activeCampaign.version,
      });
      setSegmentVersionId("");
      setDetail((current) => ({ ...current, snapshotStatus: "ready", snapshot }));
      setMessage({
        en: "Recipient snapshot finalized immutably.",
        tr: "Alıcı özeti değiştirilemez biçimde finalize edildi.",
        isError: false,
      });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({
        en: `Failed to finalize recipient snapshot: ${code}`,
        tr: `Alıcı özeti finalize edilemedi: ${code}`,
        isError: true,
      });
    } finally { setBusy(false); }
  }

  async function enqueueExpansion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || expansionMutationPending.current) return;
    expansionMutationPending.current = true;
    setExpansionBusy(true); setMessage(undefined);
    try {
      const pending = pendingExpansionEnqueue.current;
      const sameLogicalAction = pending !== undefined && pending.campaignId === activeCampaign.id &&
        pending.segmentVersionId === expansionSegmentVersionId &&
        pending.expectedVersion === activeCampaign.version;
      const idempotencyKey = sameLogicalAction ? pending.key : client.createIdempotencyKey();
      if (!sameLogicalAction) pendingExpansionEnqueue.current = {
        campaignId: activeCampaign.id, segmentVersionId: expansionSegmentVersionId,
        expectedVersion: activeCampaign.version, key: idempotencyKey,
      };
      const expansion = await client.enqueueCampaignSnapshotExpansion(activeCampaign.id, {
        segment_version_id: expansionSegmentVersionId, expected_version: activeCampaign.version,
      }, { idempotencyKey });
      pendingExpansionEnqueue.current = undefined;
      setExpansionSegmentVersionId("");
      setDetail((current) => ({ ...current, expansionStatus: "ready", expansion }));
      setMessage({
        en: "Asynchronous recipient expansion queued.",
        tr: "Asenkron alıcı genişletme kuyruğa alındı.",
        isError: false,
      });
    } catch (error: unknown) {
      if (!(error instanceof ContractApiError) || error.mutationOutcome !== "ambiguous") {
        pendingExpansionEnqueue.current = undefined;
      }
      const code = errorCode(error);
      setMessage({
        en: `Failed to queue recipient expansion: ${code}`,
        tr: `Alıcı genişletme kuyruğa alınamadı: ${code}`,
        isError: true,
      });
    } finally {
      expansionMutationPending.current = false;
      setExpansionBusy(false);
    }
  }

  async function cancelExpansion(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || expansionMutationPending.current || detail.expansion === undefined) return;
    const expansionId = detail.expansion.id;
    expansionMutationPending.current = true;
    setExpansionBusy(true); setMessage(undefined);
    try {
      const pending = pendingExpansionCancel.current;
      const sameLogicalAction = pending !== undefined && pending.campaignId === activeCampaign.id &&
        pending.expansionId === expansionId && pending.reasonCode === expansionCancelReason;
      const idempotencyKey = sameLogicalAction ? pending.key : client.createIdempotencyKey();
      if (!sameLogicalAction) pendingExpansionCancel.current = {
        campaignId: activeCampaign.id, expansionId, reasonCode: expansionCancelReason, key: idempotencyKey,
      };
      const expansion = await client.cancelCampaignSnapshotExpansion(
        activeCampaign.id, expansionId, { reason_code: expansionCancelReason }, { idempotencyKey },
      );
      pendingExpansionCancel.current = undefined;
      setDetail((current) => ({ ...current, expansionStatus: "ready", expansion }));
      setMessage({
        en: "Asynchronous recipient expansion cancellation requested.",
        tr: "Asenkron alıcı genişletme iptal isteği kaydedildi.",
        isError: false,
      });
    } catch (error: unknown) {
      if (!(error instanceof ContractApiError) || error.mutationOutcome !== "ambiguous") {
        pendingExpansionCancel.current = undefined;
      }
      const code = errorCode(error);
      setMessage({
        en: `Failed to cancel recipient expansion: ${code}`,
        tr: `Alıcı genişletme iptal edilemedi: ${code}`,
        isError: true,
      });
    } finally {
      expansionMutationPending.current = false;
      setExpansionBusy(false);
    }
  }

  async function decide(decision: "approve" | "reject") {
    await mutate(
      decision === "approve"
        ? { en: "Campaign approved.", tr: "Kampanya onaylandı." }
        : { en: "Campaign returned to draft.", tr: "Kampanya taslağa döndürüldü." },
      () =>
        decision === "approve"
          ? client.approveCampaign(activeCampaign.id, { expected_version: activeCampaign.version, reason_code: reasonCode, reason_text: reasonText })
          : client.rejectCampaign(activeCampaign.id, { expected_version: activeCampaign.version, reason_code: reasonCode, reason_text: reasonText }),
    );
  }

  async function schedule(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    await mutate({ en: "Campaign scheduled.", tr: "Kampanya zamanlandı." }, () => client.scheduleCampaign(activeCampaign.id, {
      expected_version: activeCampaign.version, scheduled_at: toRFC3339(scheduledAt),
      send_window_start: windowStart, send_window_end: windowEnd, reason_code: reasonCode,
    }));
  }

  async function operate(operation: "pause" | "resume" | "cancel") {
    const labels = {
      pause: { en: "Campaign paused.", tr: "Kampanya duraklatıldı." },
      resume: { en: "Campaign resumed.", tr: "Kampanya devam ettirildi." },
      cancel: { en: "Campaign cancelled.", tr: "Kampanya iptal edildi." },
    } as const;
    const request = { expected_version: activeCampaign.version, reason_code: reasonCode };
    await mutate(labels[operation], () => operation === "pause"
      ? client.pauseCampaign(activeCampaign.id, request)
      : operation === "resume" ? client.resumeCampaign(activeCampaign.id, request) : client.cancelCampaign(activeCampaign.id, request));
  }

  async function testSend(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (expansionMutationPending.current) return;
    setBusy(true); setMessage(undefined);
    try {
      const result = await client.testSendCampaign(activeCampaign.id, { recipient, policy_version: policyVersion });
      setRecipient("");
      setMessage({
        en: `Test send accepted durably: …${result.id.slice(-8)}.`,
        tr: `Test gönderimi dayanıklı biçimde kabul edildi: …${result.id.slice(-8)}.`,
        isError: false,
      });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({
        en: `Test send rejected: ${code}`,
        tr: `Test gönderimi kabul edilmedi: ${code}`,
        isError: true,
      });
    } finally { setBusy(false); }
  }

  return (
    <>
      <section className="operations-card operations-full" aria-labelledby="campaign-summary-title">
        <div className="operations-card-heading"><h2 id="campaign-summary-title">{l("Campaign summary", "Kampanya özeti")}</h2><button className="text-button" type="button" disabled={busy || expansionBusy || expansionPolling} onClick={() => void load()}>{l("Refresh", "Yenile")}</button></div>
        <dl className="metric-grid phase4-metrics">
          <div><dt>{l("Name", "Ad")}</dt><dd>{campaign.name}</dd></div><div><dt>{l("State", "Durum")}</dt><dd><span className="status-pill">{campaign.state}</span></dd></div>
          <div><dt>{l("Version lock", "Sürüm kilidi")}</dt><dd>{campaign.version}</dd></div><div><dt>{l("Message class", "Mesaj sınıfı")}</dt><dd>{campaign.message_class}</dd></div>
          <div><dt>{l("Requested TPS", "İstenen TPS")}</dt><dd>{campaign.requested_rate_tps}</dd></div><div><dt>{l("Timezone", "Zaman dilimi")}</dt><dd>{campaign.timezone}</dd></div>
          <div><dt>{l("Review", "İnceleme")}</dt><dd>{campaign.review_required ? l("Required", "Gerekli") : l("Not required", "Gerekli değil")}</dd></div><div><dt>{l("Updated", "Güncelleme")}</dt><dd>{formatDateTime(campaign.updated_at, locale)}</dd></div>
        </dl>
      </section>
      <section className="operations-card operations-full" aria-labelledby="campaign-snapshot-title">
        <h2 id="campaign-snapshot-title">{l("Immutable recipient snapshot", "Immutable alıcı özeti")}</h2>
        <PermissionNote allowed={canManage} permission="campaigns.manage" />
        {detail.snapshotStatus === "loading" && <WorkspaceState state="loading" />}
        {detail.snapshotStatus === "empty" && <>
          <WorkspaceState state="empty" detail={l("No finalized recipient snapshot yet. Select an active segment version to generate server-side recipient, suppression, template, and pricing evidence.", "Henüz finalize edilmiş alıcı özeti yok. Aktif segment sürümünü seçerek sunucuda güncel alıcı, suppression, şablon ve fiyat kanıtı üretin.")} />
          <form className="operations-form" onSubmit={finalizeSnapshot}>
            <label htmlFor="campaign-segment-version">{l("Segment version ID", "Segment sürüm kimliği")}<input id="campaign-segment-version" required pattern={UUID_INPUT_PATTERN} value={segmentVersionId} onChange={(event) => setSegmentVersionId(event.target.value)} /></label>
            <button className="primary-button" disabled={!canManage || busy || expansionBusy || detail.expansionStatus !== "empty" || !["draft", "previewing"].includes(campaign.state)}>{l("Finalize recipient snapshot", "Alıcı özetini finalize et")}</button>
          </form>
        </>}
        {detail.snapshotStatus === "error" && <WorkspaceState state="error" detail={l(`Unable to load snapshot: ${detail.snapshotCode ?? "snapshot_unavailable"}`, `Özet alınamadı: ${detail.snapshotCode ?? "snapshot_unavailable"}`)} />}
        {detail.snapshotStatus === "ready" && detail.snapshot !== undefined && <dl className="metric-grid phase4-metrics">
          <div><dt>{l("Total", "Toplam")}</dt><dd>{detail.snapshot.total_count}</dd></div><div><dt>{l("Eligible", "Uygun")}</dt><dd>{detail.snapshot.eligible_count}</dd></div>
          <div><dt>Suppressed</dt><dd>{detail.snapshot.suppressed_count}</dd></div><div><dt>{l("Invalid", "Geçersiz")}</dt><dd>{detail.snapshot.invalid_count}</dd></div>
          <div><dt>{l("Policy", "Politika")}</dt><dd>{detail.snapshot.policy_version}</dd></div><div><dt>{l("Price", "Fiyat")}</dt><dd>{detail.snapshot.price_version}</dd></div>
        </dl>}
      </section>
      <section
        className="operations-card operations-full"
        aria-labelledby="campaign-expansion-title"
        aria-busy={detail.expansionStatus === "loading" || expansionBusy || expansionPolling}
      >
        <h2 id="campaign-expansion-title">{l("Asynchronous recipient expansion", "Asenkron alıcı genişletme")}</h2>
        <PermissionNote allowed={canManage} permission="campaigns.manage" />
        <p className="field-help">{l("This view displays aggregate counters and integrity hashes only; no recipient material is included.", "Bu görünüm yalnız toplu sayaçları ve bütünlük hash’lerini gösterir; alıcı materyali içermez.")}</p>
        {detail.expansionStatus === "loading" && <WorkspaceState state="loading" />}
        {detail.expansionStatus === "empty" && <>
          <WorkspaceState state="empty" detail={l("No active expansion job. Queue a segment version against the immutable campaign version.", "Aktif genişletme işi yok. Segment sürümünü değişmez kampanya sürümüyle kuyruğa alın.")} />
          <form className="operations-form" onSubmit={enqueueExpansion}>
            <label htmlFor="campaign-expansion-segment-version">{l("Expansion segment version ID", "Genişletme segment sürüm kimliği")}<input id="campaign-expansion-segment-version" required pattern={UUID_INPUT_PATTERN} value={expansionSegmentVersionId} onChange={(event) => setExpansionSegmentVersionId(event.target.value)} /></label>
            <button className="primary-button" disabled={!canManage || busy || expansionBusy || detail.snapshotStatus !== "empty" || !["draft", "previewing"].includes(campaign.state)}>{l("Queue expansion", "Genişletmeyi kuyruğa al")}</button>
          </form>
        </>}
        {detail.expansionStatus === "error" && <WorkspaceState state="error" detail={l(`Unable to load expansion: ${detail.expansionCode ?? "expansion_unavailable"}`, `Genişletme alınamadı: ${detail.expansionCode ?? "expansion_unavailable"}`)} />}
        {detail.expansionStatus === "ready" && detail.expansion !== undefined && <>
          <dl className="metric-grid phase4-metrics">
            <div><dt>{l("Status", "Durum")}</dt><dd><span className="status-pill">{detail.expansion.status}</span></dd></div>
            <div><dt>{l("Scanned", "Taranan")}</dt><dd>{detail.expansion.scanned_count}</dd></div>
            <div><dt>{l("Total", "Toplam")}</dt><dd>{detail.expansion.total_count}</dd></div>
            <div><dt>{l("Eligible", "Uygun")}</dt><dd>{detail.expansion.eligible_count}</dd></div>
            <div><dt>Suppressed</dt><dd>{detail.expansion.suppressed_count}</dd></div>
            <div><dt>{l("Invalid", "Geçersiz")}</dt><dd>{detail.expansion.invalid_count}</dd></div>
            <div><dt>{l("Attempts", "Deneme")}</dt><dd>{detail.expansion.attempt_count}</dd></div>
            <div><dt>{l("Updated", "Güncelleme")}</dt><dd>{formatDateTime(detail.expansion.updated_at, locale)}</dd></div>
          </dl>
          <p className="field-help">{l("Material hash:", "Materyal hash:")} <code aria-label={l("Material hash", "Materyal hash")}>{detail.expansion.material_hash}</code></p>
          {detail.expansion.cancellation_reason !== undefined && <p className="field-help">{l("Cancellation reason:", "İptal gerekçesi:")} <code>{detail.expansion.cancellation_reason}</code></p>}
          {["queued", "running"].includes(detail.expansion.status) && <form className="operations-form" onSubmit={cancelExpansion}>
            <label htmlFor="campaign-expansion-cancel-reason">{l("Cancellation reason code", "İptal gerekçe kodu")}<input id="campaign-expansion-cancel-reason" required pattern="[a-z][a-z0-9_]{1,62}" maxLength={63} value={expansionCancelReason} onChange={(event) => setExpansionCancelReason(event.target.value)} /></label>
            <button className="danger-button" disabled={!canManage || busy || expansionBusy || expansionPolling}>{l("Cancel expansion", "Genişletmeyi iptal et")}</button>
          </form>}
        </>}
      </section>
      <section className="operations-card" aria-labelledby="campaign-review-title">
        <h2 id="campaign-review-title">{l("Review and decision", "İnceleme ve karar")}</h2>
        <PermissionNote allowed={canManage || canApprove} permission="campaigns.manage / campaigns.approve" />
        <p className="field-help">{l("Approval and rejection enforce fresh step-up authentication and an independent reviewer distinct from the campaign author server-side.", "Onay ve ret sunucuda güncel step-up ile kampanya yazarından bağımsız inceleyiciyi zorunlu tutar.")}</p>
        <form className="operations-form" onSubmit={(event) => event.preventDefault()}>
          <label htmlFor="campaign-reason-code">{l("Reason code", "Gerekçe kodu")}<input id="campaign-reason-code" required pattern="[a-z][a-z0-9_]{1,62}" maxLength={63} value={reasonCode} onChange={(event) => setReasonCode(event.target.value)} /></label>
          <label htmlFor="campaign-policy-version">{l("Policy version", "Politika sürümü")}<input id="campaign-policy-version" required maxLength={128} value={policyVersion} onChange={(event) => setPolicyVersion(event.target.value)} /></label>
          <label htmlFor="campaign-reason-text">{l("Decision rationale", "Karar açıklaması")}<textarea id="campaign-reason-text" required maxLength={1000} value={reasonText} onChange={(event) => setReasonText(event.target.value)} /></label>
          <div className="phase4-action-row">
            <button className="secondary-button" type="button" disabled={!canManage || busy || expansionBusy || !["draft", "previewing"].includes(campaign.state) || detail.snapshotStatus !== "ready" || policyVersion === ""} onClick={() => void submitReview()}>{l("Submit for review", "İncelemeye gönder")}</button>
            <button className="primary-button" type="button" disabled={!canApprove || busy || expansionBusy || campaign.state !== "ready_for_review" || reasonText.trim() === ""} onClick={() => void decide("approve")}>{l("Approve", "Onayla")}</button>
            <button className="danger-button" type="button" disabled={!canApprove || busy || expansionBusy || campaign.state !== "ready_for_review" || reasonText.trim() === ""} onClick={() => void decide("reject")}>{l("Reject", "Reddet")}</button>
          </div>
        </form>
      </section>
      <section className="operations-card" aria-labelledby="campaign-schedule-title">
        <h2 id="campaign-schedule-title">{l("Scheduling", "Zamanlama")}</h2>
        <p className="field-help">{l("Scheduling is available only for approved campaigns with fresh server-side step-up authentication.", "Zamanlama yalnız onaylı kampanyada ve güncel server-side step-up ile açılır.")}</p>
        <form className="operations-form" onSubmit={schedule}>
          <label htmlFor="campaign-scheduled-at">{l("Send time", "Gönderim zamanı")}<input id="campaign-scheduled-at" type="datetime-local" required value={scheduledAt} onChange={(event) => setScheduledAt(event.target.value)} /></label>
          <div className="phase4-time-grid">
            <label htmlFor="campaign-window-start">{l("Window start", "Pencere başlangıcı")}<input id="campaign-window-start" type="time" required value={windowStart} onChange={(event) => setWindowStart(event.target.value)} /></label>
            <label htmlFor="campaign-window-end">{l("Window end", "Pencere bitişi")}<input id="campaign-window-end" type="time" required value={windowEnd} onChange={(event) => setWindowEnd(event.target.value)} /></label>
          </div>
          <button className="primary-button" disabled={!canManage || busy || expansionBusy || campaign.state !== "approved"}>{l("Schedule approved campaign", "Onaylı kampanyayı zamanla")}</button>
        </form>
      </section>
      <section className="operations-card" aria-labelledby="campaign-operation-title">
        <h2 id="campaign-operation-title">{l("Execution control", "Çalışma kontrolü")}</h2>
        <p className="field-help">{l("Every operation sends the current campaign version as an optimistic lock.", "Her işlem mevcut kampanya sürümünü optimistic lock olarak gönderir.")}</p>
        <div className="phase4-action-row">
          <button className="secondary-button" type="button" disabled={!canManage || busy || expansionBusy || !["scheduled", "running"].includes(campaign.state)} onClick={() => void operate("pause")}>{l("Pause", "Duraklat")}</button>
          <button className="secondary-button" type="button" disabled={!canManage || busy || expansionBusy || campaign.state !== "paused"} onClick={() => void operate("resume")}>{l("Resume", "Devam ettir")}</button>
          <button className="danger-button" type="button" disabled={!canManage || busy || expansionBusy || terminal} onClick={() => void operate("cancel")}>{l("Cancel", "İptal et")}</button>
        </div>
      </section>
      <section className="operations-card" aria-labelledby="campaign-test-title">
        <h2 id="campaign-test-title">{l("Tokenized test send", "Tokenized test gönderimi")}</h2>
        <PermissionNote allowed={canTest} permission="campaigns.test_send" />
        <p className="field-help">{l("Test sends also enforce fresh server-side step-up authentication and all compliance gates.", "Test gönderimi de sunucuda güncel step-up ve tüm compliance kapılarını uygular.")}</p>
        <form className="operations-form" onSubmit={testSend}>
          <label htmlFor="campaign-test-recipient">{l("Test recipient", "Test alıcısı")}<input id="campaign-test-recipient" required minLength={10} maxLength={64} autoComplete="tel" inputMode="tel" value={recipient} onChange={(event) => setRecipient(event.target.value)} /></label>
          <button className="primary-button" disabled={!canTest || busy || expansionBusy || policyVersion === ""}>{l("Send test", "Test gönder")}</button>
        </form>
      </section>
      <ActionMessage message={message} />
    </>
  );
}

interface PendingSuppressionCreate {
  readonly msisdn: string;
  readonly reasonCode: string;
  readonly source: SuppressionSource;
  readonly evidenceObjectId: string;
  readonly expiresAt?: string;
  readonly key: string;
}

interface PendingSuppressionLift {
  readonly suppressionId: string;
  readonly reasonCode: string;
  readonly key: string;
}

export function ConsentsWorkspace({ client }: { readonly client: ContractClient }) {
  const { l, locale } = useLocale();
  const [brandId, setBrandId] = useState("");
  const [recipient, setRecipient] = useState("");
  const [occurredAt, setOccurredAt] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<ConsentProjection | undefined>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<ActionNotice | undefined>(undefined);
  const canManage = client.canMutate("compliance.consent.manage");

  const [suppressionCursor, setSuppressionCursor] = useState<string | undefined>();
  const [suppressionPage, setSuppressionPage] = useState<PageState<Suppression>>({
    status: "loading", items: [],
  });
  const [suppressionMsisdn, setSuppressionMsisdn] = useState("");
  const [suppressionReason, setSuppressionReason] = useState("manual_block");
  const [suppressionSource, setSuppressionSource] = useState<SuppressionSource>("manual");
  const [suppressionEvidenceId, setSuppressionEvidenceId] = useState("");
  const [suppressionExpiresAt, setSuppressionExpiresAt] = useState("");
  const [liftTargetId, setLiftTargetId] = useState<string | undefined>();
  const [liftReason, setLiftReason] = useState("manual_release");
  const [suppressionBusy, setSuppressionBusy] = useState(false);
  const [suppressionMessage, setSuppressionMessage] = useState<ActionNotice | undefined>(undefined);
  const suppressionMutationPending = useRef(false);
  const suppressionReadGeneration = useRef(0);
  const suppressionReadOwner = useRef<{
    readonly controller: AbortController;
    readonly generation: number;
  } | undefined>(undefined);
  const suppressionRefreshPending = useRef(false);
  const pendingSuppressionCreate = useRef<PendingSuppressionCreate | undefined>(undefined);
  const pendingSuppressionLift = useRef<PendingSuppressionLift | undefined>(undefined);
  const canReadSuppressions = client.hasPermission("contacts.suppression.manage");
  const canManageSuppressions = client.canMutate("contacts.suppression.manage");

  const reconcileSuppressions = useCallback((items: readonly Suppression[]) => {
    const pendingLift = pendingSuppressionLift.current;
    if (
      pendingLift !== undefined &&
      items.some((item) =>
        item.id === pendingLift.suppressionId &&
        item.status === "lifted" &&
        item.lift_reason_code === pendingLift.reasonCode)
    ) {
      pendingSuppressionLift.current = undefined;
      setLiftTargetId(undefined);
      setSuppressionMessage({
        en: "Previous suppression lift confirmed from the list.",
        tr: "Önceki suppression kaldırma sonucu listeden doğrulandı.",
        isError: false,
      });
    }
  }, []);

  const loadSuppressions = useCallback(() => {
    suppressionReadOwner.current?.controller.abort();
    const generation = suppressionReadGeneration.current + 1;
    suppressionReadGeneration.current = generation;
    if (!canReadSuppressions) {
      suppressionReadOwner.current = undefined;
      setSuppressionPage({ status: "ready", items: [] });
      return Promise.resolve();
    }
    const controller = new AbortController();
    suppressionReadOwner.current = { controller, generation };
    const ownsRead = () =>
      suppressionReadOwner.current?.generation === generation &&
      !controller.signal.aborted;
    setSuppressionPage({ status: "loading", items: [] });
    return client.listSuppressions({
      limit: 50,
      ...(suppressionCursor === undefined ? {} : { cursor: suppressionCursor }),
    }, controller.signal).then((page) => {
      if (!ownsRead()) return;
      reconcileSuppressions(page.items);
      setSuppressionPage({
        status: "ready",
        items: page.items,
        ...(page.next_cursor === undefined ? {} : { nextCursor: page.next_cursor }),
      });
    }).catch((error: unknown) => {
      if (!ownsRead()) return;
      setSuppressionPage({ status: "error", items: [], code: errorCode(error) });
    }).finally(() => {
      if (suppressionReadOwner.current?.generation === generation) {
        suppressionReadOwner.current = undefined;
      }
    });
  }, [canReadSuppressions, client, reconcileSuppressions, suppressionCursor]);

  useEffect(() => {
    void loadSuppressions();
    return () => {
      suppressionReadGeneration.current += 1;
      suppressionReadOwner.current?.controller.abort();
      suppressionReadOwner.current = undefined;
      suppressionRefreshPending.current = false;
    };
  }, [loadSuppressions]);

  function refreshSuppressions() {
    if (suppressionRefreshPending.current) return;
    suppressionRefreshPending.current = true;
    void loadSuppressions().finally(() => {
      suppressionRefreshPending.current = false;
    });
  }

  async function lookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true); setMessage(undefined); setResult(undefined);
    try {
      const consent = await client.lookupConsent({ brand_id: brandId, recipient });
      setResult(consent);
      setMessage({
        en: "PII-free consent status loaded.",
        tr: "PII içermeyen izin durumu yüklendi.",
        isError: false,
      });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({
        en: `Failed to look up consent status: ${code}`,
        tr: `İzin durumu alınamadı: ${code}`,
        isError: true,
      });
    } finally { setBusy(false); }
  }

  async function applyRET(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!confirmed) return;
    setBusy(true); setMessage(undefined);
    try {
      const applied = await client.applyConsentRET({
        brand_id: brandId, recipient, status: "RET", occurred_at: toRFC3339(occurredAt),
      });
      setResult(undefined); setRecipient(""); setConfirmed(false);
      setMessage({
        en: `RET recorded atomically; ${applied.cancelled_recipient_count} pending recipient(s) cancelled${applied.replayed ? " (idempotent replay)" : ""}.`,
        tr: `RET atomik olarak kaydedildi; ${applied.cancelled_recipient_count} bekleyen alıcı iptal edildi${applied.replayed ? " (idempotent replay)" : ""}.`,
        isError: false,
      });
    } catch (error: unknown) {
      const code = errorCode(error);
      setMessage({
        en: `Failed to record RET: ${code}`,
        tr: `RET kaydedilemedi: ${code}`,
        isError: true,
      });
    } finally { setBusy(false); }
  }

  async function createSuppression(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (suppressionMutationPending.current) return;
    let expiresAt: string | undefined;
    try {
      expiresAt = suppressionExpiresAt === "" ? undefined : toRFC3339(suppressionExpiresAt);
    } catch (error: unknown) {
      const code = errorCode(error);
      setSuppressionMessage({
        en: `Failed to create suppression: ${code}`,
        tr: `Suppression oluşturulamadı: ${code}`,
        isError: true,
      });
      return;
    }
    suppressionMutationPending.current = true;
    setSuppressionBusy(true); setSuppressionMessage(undefined);
    try {
      const pending = pendingSuppressionCreate.current;
      const sameLogicalAction = pending !== undefined &&
        pending.msisdn === suppressionMsisdn &&
        pending.reasonCode === suppressionReason &&
        pending.source === suppressionSource &&
        pending.evidenceObjectId === suppressionEvidenceId &&
        pending.expiresAt === expiresAt;
      const idempotencyKey = sameLogicalAction ? pending.key : client.createIdempotencyKey();
      if (!sameLogicalAction) {
        pendingSuppressionCreate.current = {
          msisdn: suppressionMsisdn,
          reasonCode: suppressionReason,
          source: suppressionSource,
          evidenceObjectId: suppressionEvidenceId,
          ...(expiresAt === undefined ? {} : { expiresAt }),
          key: idempotencyKey,
        };
      }
      const created = await client.createSuppression({
        msisdn: suppressionMsisdn,
        reason_code: suppressionReason,
        source: suppressionSource,
        evidence_object_id: suppressionEvidenceId,
        ...(expiresAt === undefined ? {} : { expires_at: expiresAt }),
      }, { idempotencyKey });
      pendingSuppressionCreate.current = undefined;
      setSuppressionMsisdn("");
      setSuppressionEvidenceId("");
      setSuppressionExpiresAt("");
      setSuppressionCursor(undefined);
      setSuppressionPage((current) => ({
        status: "ready",
        items: [created, ...current.items.filter((item) => item.id !== created.id)].slice(0, 50),
        ...(current.nextCursor === undefined ? {} : { nextCursor: current.nextCursor }),
      }));
      setSuppressionMessage({
        en: "PII-free suppression metadata record created.",
        tr: "PII içermeyen suppression metadata kaydı oluşturuldu.",
        isError: false,
      });
    } catch (error: unknown) {
      if (!(error instanceof ContractApiError) || error.mutationOutcome !== "ambiguous") {
        pendingSuppressionCreate.current = undefined;
      }
      const code = errorCode(error);
      setSuppressionMessage({
        en: `Failed to create suppression: ${code}`,
        tr: `Suppression oluşturulamadı: ${code}`,
        isError: true,
      });
    } finally {
      suppressionMutationPending.current = false;
      setSuppressionBusy(false);
    }
  }

  async function liftSuppression(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (suppressionMutationPending.current || liftTargetId === undefined) return;
    suppressionMutationPending.current = true;
    setSuppressionBusy(true); setSuppressionMessage(undefined);
    try {
      const pending = pendingSuppressionLift.current;
      const sameLogicalAction = pending !== undefined &&
        pending.suppressionId === liftTargetId &&
        pending.reasonCode === liftReason;
      const idempotencyKey = sameLogicalAction ? pending.key : client.createIdempotencyKey();
      if (!sameLogicalAction) {
        pendingSuppressionLift.current = {
          suppressionId: liftTargetId, reasonCode: liftReason, key: idempotencyKey,
        };
      }
      const lifted = await client.liftSuppression(
        liftTargetId, { reason_code: liftReason }, { idempotencyKey },
      );
      pendingSuppressionLift.current = undefined;
      setLiftTargetId(undefined);
      setSuppressionPage((current) => ({
        status: "ready",
        items: current.items.map((item) => item.id === lifted.id ? lifted : item),
        ...(current.nextCursor === undefined ? {} : { nextCursor: current.nextCursor }),
      }));
      setSuppressionMessage({
        en: "Suppression lifted with recorded reason.",
        tr: "Suppression gerekçeli olarak kaldırıldı.",
        isError: false,
      });
    } catch (error: unknown) {
      if (!(error instanceof ContractApiError) || error.mutationOutcome !== "ambiguous") {
        pendingSuppressionLift.current = undefined;
      }
      const code = errorCode(error);
      setSuppressionMessage({
        en: `Failed to lift suppression: ${code}`,
        tr: `Suppression kaldırılamadı: ${code}`,
        isError: true,
      });
    } finally {
      suppressionMutationPending.current = false;
      setSuppressionBusy(false);
    }
  }

  return (
    <>
      <section className="operations-card" aria-labelledby="consent-lookup-title">
        <h2 id="consent-lookup-title">{l("Consent lookup", "İzin sorgulama")}</h2>
        <p className="field-help">{l("The recipient is sent only in the request body, tokenized immediately on the server, and never returned in responses.", "Alıcı yalnız istek gövdesinde gider, sunucuda hemen token'a çevrilir ve yanıtta dönmez.")}</p>
        <form className="operations-form" onSubmit={lookup}>
          <label htmlFor="consent-brand">{l("Brand ID", "Marka kimliği")}<input id="consent-brand" required pattern={UUID_INPUT_PATTERN} value={brandId} onChange={(event) => setBrandId(event.target.value)} /></label>
          <label htmlFor="consent-recipient">{l("Recipient phone", "Alıcı telefonu")}<input id="consent-recipient" required minLength={10} maxLength={64} autoComplete="tel" inputMode="tel" value={recipient} onChange={(event) => setRecipient(event.target.value)} /></label>
          <button className="secondary-button" disabled={busy}>{l("Check consent status", "İzin durumunu sorgula")}</button>
        </form>
      </section>
      <section className="operations-card danger-zone" aria-labelledby="consent-ret-title">
        <h2 id="consent-ret-title">{l("RET opt-out record", "RET opt-out kaydı")}</h2>
        <PermissionNote allowed={canManage} permission="compliance.consent.manage" />
        <p className="field-help">{l("RET mutations require fresh server-side step-up authentication; opt-in approval records are not accepted on this surface.", "RET mutation'ı sunucuda güncel step-up gerektirir ve ONAY kaydı bu yüzeyden kabul edilmez.")}</p>
        <form className="operations-form" onSubmit={applyRET}>
          <label htmlFor="consent-occurred-at">{l("Consent event time", "İzin olayı zamanı")}<input id="consent-occurred-at" type="datetime-local" required value={occurredAt} onChange={(event) => setOccurredAt(event.target.value)} /></label>
          <label className="phase4-check" htmlFor="consent-confirm">
            <input id="consent-confirm" type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
            {l("I confirm that recording RET for this recipient will create a suppression and cancel pending deliveries.", "Bu alıcı için RET kaydının suppression ve bekleyen gönderim iptali oluşturacağını onaylıyorum.")}
          </label>
          <button className="danger-button" disabled={!canManage || !confirmed || busy || recipient === "" || brandId === ""}>{l("Record RET", "RET kaydet")}</button>
        </form>
      </section>
      <section className="operations-card operations-full" aria-labelledby="consent-result-title">
        <h2 id="consent-result-title">{l("PII-free consent result", "PII içermeyen izin sonucu")}</h2>
        {result === undefined ? <WorkspaceState state="empty" detail={l("Run a lookup for a brand and recipient.", "Bir marka ve alıcı için sorgu çalıştırın.")} /> : (
          <dl className="metric-grid phase4-metrics">
            <div><dt>{l("Status", "Durum")}</dt><dd><span className="status-pill">{result.status}</span></dd></div>
            <div><dt>{l("Consent type", "İzin tipi")}</dt><dd>{result.consent_type}</dd></div><div><dt>{l("Source", "Kaynak")}</dt><dd>{result.source}</dd></div>
            <div><dt>{l("Event time", "Olay zamanı")}</dt><dd>{formatDateTime(result.consent_occurred_at, locale)}</dd></div>
            <div><dt>{l("Cache expiry", "Cache bitişi")}</dt><dd>{formatDateTime(result.cache_expires_at, locale)}</dd></div><div><dt>{l("Stale", "Bayat")}</dt><dd>{result.stale ? l("Yes", "Evet") : l("No", "Hayır")}</dd></div>
          </dl>
        )}
      </section>
      <section
        className="operations-card"
        aria-labelledby="suppression-create-title"
        aria-busy={suppressionBusy}
      >
        <h2 id="suppression-create-title">{l("Create suppression", "Suppression oluştur")}</h2>
        <PermissionNote
          allowed={canManageSuppressions}
          permission="contacts.suppression.manage"
        />
        <p className="field-help">
          {l("The recipient is tokenized only in the request body. An evidence ID is required, and neither recipient nor evidence is returned in the response.", "Alıcı yalnız istek gövdesinde tokenlaştırılır. Evidence kimliği zorunludur ve yanıtta alıcı/evidence dönmez.")}
        </p>
        <form className="operations-form" onSubmit={createSuppression}>
          <label htmlFor="suppression-msisdn">{l("Suppression recipient", "Suppression alıcısı")}<input id="suppression-msisdn" required minLength={10} maxLength={32} autoComplete="tel" inputMode="tel" value={suppressionMsisdn} onChange={(event) => setSuppressionMsisdn(event.target.value)} /></label>
          <label htmlFor="suppression-reason">{l("Suppression reason code", "Suppression gerekçe kodu")}<input id="suppression-reason" required pattern="[a-z][a-z0-9_]{1,62}" maxLength={63} value={suppressionReason} onChange={(event) => setSuppressionReason(event.target.value)} /></label>
          <label htmlFor="suppression-source">{l("Suppression source", "Suppression kaynağı")}<select id="suppression-source" required value={suppressionSource} onChange={(event) => setSuppressionSource(event.target.value as SuppressionSource)}>
            {SUPPRESSION_SOURCES.map((source) => <option key={source} value={source}>{source}</option>)}
          </select></label>
          <label htmlFor="suppression-evidence">{l("Canonical evidence UUID", "Canonical evidence UUID")}<input id="suppression-evidence" required pattern={UUID_INPUT_PATTERN} value={suppressionEvidenceId} onChange={(event) => setSuppressionEvidenceId(event.target.value)} /></label>
          <label htmlFor="suppression-expires">{l("Optional expiration time", "Opsiyonel bitiş zamanı")}<input id="suppression-expires" type="datetime-local" value={suppressionExpiresAt} onChange={(event) => setSuppressionExpiresAt(event.target.value)} /></label>
          <button className="primary-button" disabled={!canManageSuppressions || suppressionBusy}>{l("Create suppression", "Suppression oluştur")}</button>
        </form>
      </section>
      <section
        className="operations-card operations-full"
        aria-labelledby="suppression-list-title"
        aria-busy={suppressionPage.status === "loading" || suppressionBusy}
      >
        <div className="operations-card-heading">
          <h2 id="suppression-list-title">{l("PII-free suppression records", "PII içermeyen suppression kayıtları")}</h2>
          <button className="text-button" type="button" disabled={!canReadSuppressions || suppressionBusy || suppressionPage.status === "loading"} onClick={refreshSuppressions}>{l("Refresh", "Yenile")}</button>
        </div>
        <PermissionNote
          allowed={canReadSuppressions}
          permission="contacts.suppression.manage"
        />
        <PageBody
          state={suppressionPage.status}
          code={suppressionPage.code}
          empty={suppressionPage.items.length === 0}
        >
          <div className="table-scroll" tabIndex={0} aria-label={l("Suppression metadata table", "Suppression metadata tablosu")}>
            <table>
              <thead><tr><th scope="col">{l("Record", "Kayıt")}</th><th scope="col">{l("Status", "Durum")}</th><th scope="col">{l("Reason", "Gerekçe")}</th><th scope="col">{l("Source", "Kaynak")}</th><th scope="col">{l("Starts", "Başlangıç")}</th><th scope="col">{l("Expires", "Bitiş")}</th><th scope="col">{l("Lift reason", "Kaldırma")}</th><th scope="col">{l("Action", "İşlem")}</th></tr></thead>
              <tbody>{suppressionPage.items.map((item) => <tr key={item.id}>
                <td><code>…{item.id.slice(-8)}</code></td>
                <td><span className="status-pill">{item.status}</span></td>
                <td>{item.reason_code}</td>
                <td>{item.source}</td>
                <td>{formatDateTime(item.starts_at, locale)}</td>
                <td>{item.expires_at === undefined ? l("No expiry", "Süresiz") : formatDateTime(item.expires_at, locale)}</td>
                <td>{item.lift_reason_code ?? "—"}</td>
                <td><button className="text-button" type="button" aria-pressed={liftTargetId === item.id} disabled={!canManageSuppressions || suppressionBusy || item.status !== "active"} onClick={() => setLiftTargetId(item.id)}>{l("Prepare lift", "Kaldırmayı hazırla")}</button></td>
              </tr>)}</tbody>
            </table>
          </div>
        </PageBody>
          <CursorControls
            busy={suppressionBusy || suppressionPage.status === "loading"}
            cursor={suppressionCursor}
            nextCursor={suppressionPage.nextCursor}
            onFirst={() => setSuppressionCursor(undefined)}
            onNext={setSuppressionCursor}
          />
      </section>
      <section
        className="operations-card danger-zone"
        aria-labelledby="suppression-lift-title"
        aria-busy={suppressionBusy}
      >
        <h2 id="suppression-lift-title">{l("Lift active suppression", "Aktif suppression kaldırma")}</h2>
        <PermissionNote
          allowed={canManageSuppressions}
          permission="contacts.suppression.manage"
        />
        {liftTargetId === undefined
          ? <WorkspaceState state="empty" detail={l("Select an active suppression record from the list.", "Listeden active durumdaki bir suppression kaydı seçin.")} />
          : <form className="operations-form" onSubmit={liftSuppression}>
            <p className="field-help">{l("Selected metadata record:", "Seçili metadata kaydı:")} <code>…{liftTargetId.slice(-8)}</code></p>
            <label htmlFor="suppression-lift-reason">{l("Lift reason code", "Kaldırma gerekçe kodu")}<input id="suppression-lift-reason" required pattern="[a-z][a-z0-9_]{1,62}" maxLength={63} value={liftReason} onChange={(event) => setLiftReason(event.target.value)} /></label>
            <button className="danger-button" disabled={!canManageSuppressions || suppressionBusy}>{l("Lift suppression", "Suppression'ı kaldır")}</button>
          </form>}
      </section>
      <ActionMessage message={suppressionMessage} />
      <ActionMessage message={message} />
    </>
  );
}

function PageBody({
  children, code, empty, state,
}: {
  readonly children: ReactNode;
  readonly code?: string | undefined;
  readonly empty: boolean;
  readonly state: LoadStatus;
}) {
  const { l } = useLocale();
  if (state === "loading") return <WorkspaceState state="loading" />;
  if (state === "error") {
    const resolvedCode = code ?? "query_unavailable";
    return <WorkspaceState state="error" detail={l(`Error code: ${resolvedCode}`, `Hata kodu: ${resolvedCode}`)} />;
  }
  if (empty) return <WorkspaceState state="empty" />;
  return children;
}

function WorkspaceState({ state, detail }: { readonly state: "loading" | "empty" | "error"; readonly detail?: string }) {
  const { l } = useLocale();
  const content = {
    loading: [l("Loading", "Yükleniyor"), l("Loading data from secure source…", "Veriler güvenli kaynaktan alınıyor…")],
    empty: [l("No records", "Kayıt yok"), l("No records found for this view.", "Bu görünüm için kayıt bulunamadı.")],
    error: [l("Unable to load data", "Veri alınamadı"), l("The request was not applied; retry safely.", "İstek uygulanmadı; güvenli biçimde yeniden deneyin.")],
  } as const;
  return <div className={`operations-state state-${state}`} role={state === "error" ? "alert" : "status"} aria-busy={state === "loading" ? "true" : undefined}>
    <h3>{content[state][0]}</h3><p>{detail ?? content[state][1]}</p>
  </div>;
}

function PermissionNote({ allowed, permission }: { readonly allowed: boolean; readonly permission: string }) {
  const { l } = useLocale();
  return allowed ? null : <p className="dependency-note" role="status">{l("This action is disabled. Required server permission and mutation security context:", "Bu aksiyon kapalı. Gerekli sunucu izni ve mutation güvenlik bağlamı:")} <code>{permission}</code>.</p>;
}

function CursorControls({
  busy, cursor, nextCursor, onFirst, onNext,
}: {
  readonly busy: boolean;
  readonly cursor?: string | undefined;
  readonly nextCursor?: string | undefined;
  readonly onFirst: () => void;
  readonly onNext: (cursor: string) => void;
}) {
  const { l } = useLocale();
  return <nav className="cursor-nav" aria-label={l("Result pages", "Sonuç sayfaları")}>
    <button className="secondary-button" type="button" disabled={busy || cursor === undefined} onClick={onFirst}>{l("First page", "İlk sayfa")}</button>
    <span>{cursor === undefined ? l("First page", "İlk sayfa") : `Cursor …${cursor.slice(-8)}`}</span>
    <button className="secondary-button" type="button" disabled={busy || nextCursor === undefined} onClick={() => { if (nextCursor !== undefined) onNext(nextCursor); }}>{l("Next", "Sonraki")}</button>
  </nav>;
}

function ActionMessage({ message }: { readonly message: ActionNotice | undefined }) {
  const { l } = useLocale();
  if (message === undefined) return null;
  return <p className={`operations-full phase4-action-message ${message.isError ? "is-error" : "is-success"}`} role={message.isError ? "alert" : "status"}>{l(message.en, message.tr)}</p>;
}

function errorCode(error: unknown): string {
  return error instanceof ContractApiError ? error.code : "client_input_invalid";
}

function isJSONObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toRFC3339(value: string): string {
  const parsed = new Date(value);
  if (value === "" || Number.isNaN(parsed.getTime())) throw new ContractApiError(400);
  return parsed.toISOString();
}

function formatDateTime(value: string, locale: SupportedLocale): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime())
    ? pickLocale("Invalid date", "Geçersiz tarih", locale)
    : new Intl.DateTimeFormat(locale === "tr" ? "tr-TR" : "en-US", {
      dateStyle: "short", timeStyle: "short", timeZone: "Europe/Istanbul",
    }).format(parsed);
}

const UUID_INPUT_PATTERN = "[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}";
