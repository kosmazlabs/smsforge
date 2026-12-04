import {
  useCallback,
  useEffect,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";

import { useLocale } from "../../i18n";
import {
  Phase2ApiClient,
  type SenderHeader,
  type VerifiedDomain,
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

export function SenderHeadersPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">{l("Sender compliance", "Gönderici uyumu")}</p>
      <h1>{l("Sender IDs", "Gönderici başlıkları")}</h1>
      <p className="page-description">
        {l(
          "Create a sender ID draft, attach a clean evidence document from the same tenant, and track approval status.",
          "Başlık taslağı oluşturun, aynı firmaya ait temiz kanıt belgesini bağlayın ve onay durumunu izleyin.",
        )}
      </p>
      <Phase2PageAccess permission="compliance.header.read">
        {(client) => <HeadersWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function HeadersWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l } = useLocale();
  const [items, setItems] = useState<readonly SenderHeader[]>([]);
  const [displayValue, setDisplayValue] = useState("");
  const [selectedId, setSelectedId] = useState("");
  const [objectId, setObjectId] = useState("");
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const canManage = mutationAvailable(client, "compliance.header.manage");
  const messageText = message === null ? "" : l(message.en, message.tr);

  const load = useCallback((signal?: AbortSignal) => {
    setState("loading");
    return client.listHeaders(signal)
      .then((page) => {
        setItems(page.items);
        setSelectedId((current) => current || page.items[0]?.id || "");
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

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await client.createHeader(displayValue);
      setDisplayValue("");
      setMessage({
        en: "Sender ID draft created.",
        tr: "Başlık taslağı oluşturuldu.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to create sender ID: ${code}`,
        tr: `Başlık oluşturulamadı: ${code}`,
      });
    }
  }

  async function attach(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await client.attachHeaderDocument(selectedId, objectId);
      setObjectId("");
      setMessage({
        en: "Evidence object attached.",
        tr: "Kanıt nesnesi bağlandı.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to attach evidence: ${code}`,
        tr: `Kanıt bağlanamadı: ${code}`,
      });
    }
  }

  async function submit(id: string) {
    try {
      await client.submitHeader(id);
      setMessage({
        en: "Sender ID submitted for review.",
        tr: "Başlık incelemeye gönderildi.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to submit sender ID: ${code}`,
        tr: `Başlık gönderilemedi: ${code}`,
      });
    }
  }

  return (
    <div className="phase2-layout">
      <section className="phase2-card">
        <h2>{l("New sender ID", "Yeni başlık")}</h2>
        <form className="phase2-form" onSubmit={create}>
          <label>
            {l("Sender ID (3–11 characters)", "Başlık (3–11 karakter)")}
            <input
              maxLength={11}
              minLength={3}
              pattern="[A-Za-z0-9]{3,11}"
              required
              value={displayValue}
              onChange={(event) => setDisplayValue(event.target.value)}
            />
          </label>
          <button className="primary-button" disabled={!canManage}>
            {l("Create draft", "Taslak oluştur")}
          </button>
        </form>
      </section>
      <section className="phase2-card">
        <h2>{l("Evidence document", "Kanıt belgesi")}</h2>
        <form className="phase2-form" onSubmit={attach}>
          <label>
            {l("Sender ID", "Başlık")}
            <select value={selectedId} onChange={(event) => setSelectedId(event.target.value)}>
              <option value="">{l("Select a sender ID", "Başlık seçin")}</option>
              {items.map((header) => (
                <option key={header.id} value={header.id}>{header.display_value}</option>
              ))}
            </select>
          </label>
          <label>
            {l("Clean object UUID", "Temiz nesne UUID")}
            <input required value={objectId} onChange={(event) => setObjectId(event.target.value)} />
          </label>
          <button className="secondary-button" disabled={!canManage || selectedId === ""}>
            {l("Attach document", "Belgeyi bağla")}
          </button>
        </form>
      </section>
      <RecordSection
        state={state}
        empty={l("No sender IDs yet.", "Henüz başlık yok.")}
        message={messageText}
      >
        {items.map((header) => (
          <li key={header.id}>
            <div><strong>{header.display_value}</strong><span>{header.id.slice(0, 8)}</span></div>
            <span className={`status-pill status-${header.status}`}>{header.status}</span>
            {(header.status === "draft" || header.status === "correction_required") && (
              <button
                className="text-button"
                disabled={!canManage || header.evidence_object_id === undefined}
                type="button"
                onClick={() => void submit(header.id)}
              >
                {l("Submit", "Gönder")}
              </button>
            )}
          </li>
        ))}
      </RecordSection>
      {messageText !== "" && <p className="phase2-message" role="status">{messageText}</p>}
    </div>
  );
}

export function DomainsPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">{l("Sender compliance", "Gönderici uyumu")}</p>
      <h1>{l("Domain verification", "Domain doğrulama")}</h1>
      <p className="page-description">
        {l(
          "Generate a DNS TXT or well-known file challenge and track verification and review status from a single view.",
          "DNS TXT veya well-known dosya challenge'ı oluşturun; doğrulama ve inceleme durumunu tek ekrandan izleyin.",
        )}
      </p>
      <Phase2PageAccess permission="compliance.domain.read">
        {(client) => <DomainsWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function DomainsWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l } = useLocale();
  const [items, setItems] = useState<readonly VerifiedDomain[]>([]);
  const [domain, setDomain] = useState("");
  const [method, setMethod] = useState<"dns_txt" | "well_known_file">("dns_txt");
  const [challenge, setChallenge] = useState("");
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const canManage = mutationAvailable(client, "compliance.domain.manage");
  const messageText = message === null ? "" : l(message.en, message.tr);

  const load = useCallback((signal?: AbortSignal) => {
    setState("loading");
    return client.listDomains(signal)
      .then((page) => {
        setItems(page.items);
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

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const result = await client.createDomain(domain, method);
      setChallenge(result.challenge);
      setDomain("");
      setMessage({
        en: "Challenge created. Apply the value securely now.",
        tr: "Challenge oluşturuldu. Değeri güvenli biçimde şimdi uygulayın.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to create domain: ${code}`,
        tr: `Domain oluşturulamadı: ${code}`,
      });
    }
  }

  async function submit(id: string) {
    try {
      await client.submitDomain(id);
      setMessage({
        en: "Domain submitted for review.",
        tr: "Domain incelemeye gönderildi.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to submit domain: ${code}`,
        tr: `Domain gönderilemedi: ${code}`,
      });
    }
  }

  return (
    <div className="phase2-layout">
      <section className="phase2-card">
        <h2>{l("New verification", "Yeni doğrulama")}</h2>
        <form className="phase2-form" onSubmit={create}>
          <label>
            {l("Domain", "Domain")}
            <input
              autoCapitalize="none"
              maxLength={253}
              placeholder={l("example.com", "ornek.com")}
              required
              value={domain}
              onChange={(event) => setDomain(event.target.value)}
            />
          </label>
          <label>
            {l("Method", "Yöntem")}
            <select value={method} onChange={(event) =>
              setMethod(event.target.value as "dns_txt" | "well_known_file")}
            >
              <option value="dns_txt">DNS TXT</option>
              <option value="well_known_file">
                {l("Well-known file", "Well-known dosya")}
              </option>
            </select>
          </label>
          <button className="primary-button" disabled={!canManage}>
            {l("Create challenge", "Challenge oluştur")}
          </button>
        </form>
        {challenge !== "" && (
          <div className="challenge-box" role="status">
            <strong>{l("One-time challenge", "Tek seferlik challenge")}</strong>
            <code>{challenge}</code>
          </div>
        )}
      </section>
      <RecordSection
        state={state}
        empty={l("No domains yet.", "Henüz domain yok.")}
        message={messageText}
      >
        {items.map((item) => (
          <li key={item.id}>
            <div><strong>{item.domain}</strong><span>{item.verification_status}</span></div>
            <span className={`status-pill status-${item.status}`}>{item.status}</span>
            {(item.status === "draft" || item.status === "correction_required") && (
              <button
                className="text-button"
                disabled={!canManage || item.verification_status !== "verified"}
                type="button"
                onClick={() => void submit(item.id)}
              >
                {l("Submit for review", "İncelemeye gönder")}
              </button>
            )}
          </li>
        ))}
      </RecordSection>
      {messageText !== "" && <p className="phase2-message" role="status">{messageText}</p>}
    </div>
  );
}

function RecordSection({
  children,
  empty,
  message,
  state,
}: {
  readonly children: ReactNode;
  readonly empty: string;
  readonly message: string;
  readonly state: "loading" | "ready" | "error";
}) {
  const { l } = useLocale();
  const hasChildren = Array.isArray(children) ? children.length > 0 : children !== undefined;
  return (
    <section className="phase2-card phase2-span">
      <h2>{l("Applications & status", "Başvurular ve durumlar")}</h2>
      {state === "loading" && (
        <p role="status">{l("Loading records...", "Kayıtlar yükleniyor…")}</p>
      )}
      {state === "error" && (
        <p role="alert">
          {l("Failed to load records:", "Kayıtlar alınamadı:")} {message}
        </p>
      )}
      {state === "ready" && !hasChildren && <p className="phase2-empty">{empty}</p>}
      {hasChildren && <ul className="record-list">{children}</ul>}
    </section>
  );
}
