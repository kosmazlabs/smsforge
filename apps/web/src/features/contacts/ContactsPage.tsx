import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";

import { pickLocale, useLocale, type SupportedLocale } from "../../i18n";
import {
  CONTACT_CUSTOM_FIELD_DATA_TYPES,
  Phase2ApiClient,
  Phase2ApiError,
  type Contact,
  type ContactCustomField,
  type ContactCustomFieldCreateInput,
  type ContactCustomFieldDataType,
} from "../onboarding/api-client";
import {
  Phase2PageAccess,
  mutationAvailable,
  safeAPIErrorCode,
} from "../onboarding/Phase2PageAccess";

const MAX_CUSTOM_FIELD_RULE_BYTES = 16 * 1024;

interface LocalizedMessage {
  readonly en: string;
  readonly tr: string;
}

interface PendingCustomFieldMutation {
  readonly fingerprint: string;
  readonly idempotencyKey: string;
}

export function ContactsPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">{l("Contact management", "Kişi yönetimi")}</p>
      <h1>{l("Contacts", "Kişiler")}</h1>
      <p className="page-description">
        {l(
          "Phone numbers and names are sent from the client only over TLS; list responses never include full phone numbers, names, tokens, or ciphertext.",
          "Telefon ve ad bilgileri istemciden yalnız TLS üzerinden gönderilir; liste yanıtı tam telefon, isim, token veya ciphertext içermez.",
        )}
      </p>
      <Phase2PageAccess permission="contacts.read">
        {(client) => <ContactsWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function ContactsWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l, locale } = useLocale();
  const [items, setItems] = useState<readonly Contact[]>([]);
  const [state, setState] = useState<"loading" | "ready" | "error">("loading");
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const [msisdn, setMSISDN] = useState("");
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [customFieldKey, setCustomFieldKey] = useState("");
  const [customFieldName, setCustomFieldName] = useState("");
  const [customFieldType, setCustomFieldType] =
    useState<ContactCustomFieldDataType>("text");
  const [customFieldRules, setCustomFieldRules] = useState("{}");
  const [customFieldBusy, setCustomFieldBusy] = useState(false);
  const [customFieldNotice, setCustomFieldNotice] =
    useState<LocalizedMessage | null>(null);
  const [customFieldError, setCustomFieldError] = useState("");
  const [createdCustomField, setCreatedCustomField] =
    useState<ContactCustomField | undefined>(undefined);
  const canManage = mutationAvailable(client, "contacts.manage");
  const messageText = message === null ? "" : l(message.en, message.tr);
  const customFieldNoticeText =
    customFieldNotice === null ? "" : l(customFieldNotice.en, customFieldNotice.tr);
  const mounted = useRef(true);
  const customFieldController = useRef<AbortController | undefined>(undefined);
  const customFieldGeneration = useRef(0);
  const customFieldLocked = useRef(false);
  const pendingCustomField = useRef<PendingCustomFieldMutation | undefined>(undefined);

  const load = useCallback((signal?: AbortSignal) => {
    setState("loading");
    return client.listContacts(signal)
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
    mounted.current = true;
    const controller = new AbortController();
    void load(controller.signal);
    return () => {
      mounted.current = false;
      controller.abort();
      customFieldGeneration.current += 1;
      customFieldController.current?.abort();
      customFieldController.current = undefined;
      customFieldLocked.current = false;
      pendingCustomField.current = undefined;
    };
  }, [load]);

  async function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      await client.createContact({
        msisdn,
        first_name: firstName,
        last_name: lastName,
        attributes: {},
      });
      setMSISDN("");
      setFirstName("");
      setLastName("");
      setMessage({
        en: "Contact created securely.",
        tr: "Kişi güvenli biçimde oluşturuldu.",
      });
      await load();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to create contact: ${code}`,
        tr: `Kişi oluşturulamadı: ${code}`,
      });
    }
  }

  function invalidateCustomFieldCommand() {
    pendingCustomField.current = undefined;
    customFieldGeneration.current += 1;
    customFieldController.current?.abort();
    customFieldController.current = undefined;
    customFieldLocked.current = false;
    setCustomFieldBusy(false);
    setCustomFieldNotice(null);
    setCustomFieldError("");
    setCreatedCustomField(undefined);
  }

  async function createCustomField(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage || customFieldLocked.current) return;
    customFieldLocked.current = true;
    setCustomFieldBusy(true);
    setCustomFieldNotice(null);
    setCustomFieldError("");
    setCreatedCustomField(undefined);

    let controller: AbortController | undefined;
    let generation = 0;
    try {
      const input = parseCustomFieldForm(
        customFieldKey,
        customFieldName,
        customFieldType,
        customFieldRules,
      );
      const fingerprint = JSON.stringify(input);
      let pending = pendingCustomField.current;
      if (pending === undefined || pending.fingerprint !== fingerprint) {
        pending = {
          fingerprint,
          idempotencyKey: client.createIdempotencyKey(),
        };
        pendingCustomField.current = pending;
      }
      customFieldController.current?.abort();
      controller = new AbortController();
      generation = customFieldGeneration.current + 1;
      customFieldGeneration.current = generation;
      customFieldController.current = controller;

      const result = await client.createContactCustomField(
        input,
        pending.idempotencyKey,
        controller.signal,
      );
      if (
        !mounted.current ||
        controller.signal.aborted ||
        generation !== customFieldGeneration.current ||
        customFieldController.current !== controller
      ) {
        return;
      }
      pendingCustomField.current = undefined;
      setCustomFieldKey("");
      setCustomFieldName("");
      setCustomFieldType("text");
      setCustomFieldRules("{}");
      setCreatedCustomField(result);
      setCustomFieldNotice({
        en: "Custom field created with the server's exact 201 response.",
        tr: "Özel alan sunucunun exact 201 yanıtıyla oluşturuldu.",
      });
    } catch (error: unknown) {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            !controller.signal.aborted &&
            generation === customFieldGeneration.current &&
            customFieldController.current === controller
          )
        )
      ) {
        if (!isAmbiguousCustomFieldFailure(error)) {
          pendingCustomField.current = undefined;
        }
        setCustomFieldError(safeAPIErrorCode(error));
      }
    } finally {
      if (
        mounted.current &&
        (
          controller === undefined ||
          (
            generation === customFieldGeneration.current &&
            customFieldController.current === controller
          )
        )
      ) {
        if (controller !== undefined) {
          customFieldController.current = undefined;
        }
        customFieldLocked.current = false;
        setCustomFieldBusy(false);
      }
    }
  }

  return (
    <div className="phase2-layout">
      <section className="phase2-card">
        <h2>{l("New contact", "Yeni kişi")}</h2>
        <form className="phase2-form" onSubmit={create}>
          <label>
            {l("Mobile phone", "Cep telefonu")}
            <input
              autoComplete="tel"
              inputMode="tel"
              maxLength={32}
              placeholder="+90 555 111 22 33"
              required
              value={msisdn}
              onChange={(event) => setMSISDN(event.target.value)}
            />
          </label>
          <label>
            {l("First name", "Ad")}
            <input
              autoComplete="given-name"
              maxLength={200}
              value={firstName}
              onChange={(event) => setFirstName(event.target.value)}
            />
          </label>
          <label>
            {l("Last name", "Soyad")}
            <input
              autoComplete="family-name"
              maxLength={200}
              value={lastName}
              onChange={(event) => setLastName(event.target.value)}
            />
          </label>
          <button className="primary-button" disabled={!canManage}>
            {l("Add contact", "Kişi ekle")}
          </button>
        </form>
      </section>
      <section className="phase2-card" aria-labelledby="custom-field-title">
        <h2 id="custom-field-title">{l("New custom field", "Yeni özel alan")}</h2>
        <p className="field-help">
          {l(
            "This action only creates a new definition; it does not list existing custom fields or guess them on the client.",
            "Bu işlem yalnız yeni tanımı oluşturur; mevcut özel alanları listelemez veya istemcide tahmin etmez.",
          )}
        </p>
        {!canManage && (
          <p className="phase2-message" role="status">
            {l(
              "Read-only: contacts.manage permission is required.",
              "Salt okunur: contacts.manage izni gerekli.",
            )}
          </p>
        )}
        <form
          aria-label={l("Create custom field", "Özel alan oluşturma")}
          className="phase2-form"
          onSubmit={(event) => void createCustomField(event)}
        >
          <label>
            {l("Field key", "Alan anahtarı")}
            <input
              autoComplete="off"
              maxLength={63}
              pattern="[a-z][a-z0-9_]{1,62}"
              placeholder={l("customer_segment", "musteri_segmenti")}
              required
              value={customFieldKey}
              onChange={(event) => {
                invalidateCustomFieldCommand();
                setCustomFieldKey(event.target.value);
              }}
            />
          </label>
          <label>
            {l("Display name", "Görünen ad")}
            <input
              autoComplete="off"
              maxLength={200}
              required
              value={customFieldName}
              onChange={(event) => {
                invalidateCustomFieldCommand();
                setCustomFieldName(event.target.value);
              }}
            />
          </label>
          <label>
            {l("Data type", "Veri türü")}
            <select
              required
              value={customFieldType}
              onChange={(event) => {
                invalidateCustomFieldCommand();
                setCustomFieldType(event.target.value as ContactCustomFieldDataType);
              }}
            >
              {CONTACT_CUSTOM_FIELD_DATA_TYPES.map((dataType) => (
                <option key={dataType} value={dataType}>
                  {customFieldTypeLabel(dataType, locale)}
                </option>
              ))}
            </select>
          </label>
          <label>
            {l("Validation rules (JSON object)", "Doğrulama kuralları (JSON nesnesi)")}
            <textarea
              maxLength={MAX_CUSTOM_FIELD_RULE_BYTES}
              rows={5}
              spellCheck={false}
              value={customFieldRules}
              onChange={(event) => {
                invalidateCustomFieldCommand();
                setCustomFieldRules(event.target.value);
              }}
            />
          </label>
          <p className="field-help">
            {l(
              "At most 64 top-level properties and 16 KiB in UTF-8.",
              "En fazla 64 üst seviye özellik ve UTF-8 olarak 16 KiB.",
            )}
          </p>
          <button className="secondary-button" disabled={!canManage || customFieldBusy}>
            {customFieldBusy
              ? l("Creating custom field...", "Özel alan oluşturuluyor…")
              : l("Create custom field", "Özel alan oluştur")}
          </button>
        </form>
        {customFieldError !== "" && (
          <p className="phase2-message" role="alert">
            {l(
              "Failed to create custom field. Error code:",
              "Özel alan oluşturulamadı. Hata kodu:",
            )}{" "}
            {customFieldError}
          </p>
        )}
        {customFieldNoticeText !== "" && createdCustomField !== undefined && (
          <div className="phase2-message" role="status">
            <p>
              {customFieldNoticeText}{" "}
              {l(
                "Only validated authoritative metadata is shown.",
                "Yalnız doğrulanmış authoritative metadata gösteriliyor.",
              )}
            </p>
            <dl aria-label={l("Created custom field metadata", "Oluşturulan özel alan metadata")}>
              <dt>{l("ID", "Kimlik")}</dt><dd>{createdCustomField.id}</dd>
              <dt>{l("Field key", "Alan anahtarı")}</dt><dd>{createdCustomField.field_key}</dd>
              <dt>{l("Data type", "Veri türü")}</dt><dd>{createdCustomField.data_type}</dd>
              <dt>{l("Status", "Durum")}</dt><dd>{createdCustomField.status}</dd>
              <dt>{l("Created", "Oluşturulma")}</dt><dd>{createdCustomField.created_at}</dd>
              <dt>{l("Updated", "Güncellenme")}</dt><dd>{createdCustomField.updated_at}</dd>
            </dl>
          </div>
        )}
      </section>
      <section className="phase2-card phase2-span">
        <div className="phase2-card-heading">
          <h2>{l("PII-free contact view", "PII içermeyen kişi görünümü")}</h2>
          <button className="text-button" type="button" onClick={() => void load()}>
            {l("Refresh", "Yenile")}
          </button>
        </div>
        {state === "loading" && (
          <p role="status">{l("Loading contacts...", "Kişiler yükleniyor…")}</p>
        )}
        {state === "error" && (
          <p role="alert">
            {l("Failed to load contacts:", "Kişiler alınamadı:")} {messageText}
          </p>
        )}
        {state === "ready" && items.length === 0 && (
          <p className="phase2-empty">{l("No contacts yet.", "Henüz kişi yok.")}</p>
        )}
        {items.length > 0 && (
          <ul className="record-list">
            {items.map((contact) => (
              <li key={contact.id}>
                <div>
                  <strong>{l("Contact", "Kişi")} {contact.id.slice(0, 8)}</strong>
                  <span>{l("Source:", "Kaynak:")} {contact.source}</span>
                </div>
                <span className={`status-pill status-${contact.status}`}>{contact.status}</span>
              </li>
            ))}
          </ul>
        )}
      </section>
      {messageText !== "" && <p className="phase2-message" role="status">{messageText}</p>}
    </div>
  );
}

function parseCustomFieldForm(
  fieldKey: string,
  displayName: string,
  dataType: ContactCustomFieldDataType,
  rawRules: string,
): ContactCustomFieldCreateInput {
  const normalizedName = displayName.trim();
  if (
    !/^[a-z][a-z0-9_]{1,62}$/.test(fieldKey) ||
    normalizedName.length < 1 ||
    normalizedName.length > 200 ||
    /[\x00-\x1f\x7f]/.test(normalizedName) ||
    !CONTACT_CUSTOM_FIELD_DATA_TYPES.includes(dataType) ||
    new TextEncoder().encode(rawRules).byteLength > MAX_CUSTOM_FIELD_RULE_BYTES
  ) {
    throw new Phase2ApiError(400, localInvalidRequest());
  }
  let validationRules: unknown;
  try {
    validationRules = JSON.parse(rawRules);
  } catch {
    throw new Phase2ApiError(400, localInvalidRequest());
  }
  if (
    !isPlainJSONObject(validationRules) ||
    Object.keys(validationRules).length > 64
  ) {
    throw new Phase2ApiError(400, localInvalidRequest());
  }
  return {
    field_key: fieldKey,
    display_name: normalizedName,
    data_type: dataType,
    validation_rules: validationRules,
  };
}

function isPlainJSONObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const prototype = Object.getPrototypeOf(value) as unknown;
  return prototype === Object.prototype || prototype === null;
}

function localInvalidRequest() {
  return {
    error: {
      code: "invalid_request",
      message: "Invalid custom-field input.",
      request_id: "",
      retryable: false,
    },
  } as const;
}

function isAmbiguousCustomFieldFailure(error: unknown): boolean {
  return error instanceof Phase2ApiError &&
    (error.status === 0 || error.status >= 500 ||
      (error.status >= 200 && error.status < 400));
}

function customFieldTypeLabel(
  dataType: ContactCustomFieldDataType,
  locale: SupportedLocale,
): string {
  switch (dataType) {
    case "text": return pickLocale("Text", "Metin", locale);
    case "number": return pickLocale("Number", "Sayı", locale);
    case "boolean": return pickLocale("True / false", "Doğru / yanlış", locale);
    case "date": return pickLocale("Date", "Tarih", locale);
    case "enum": return pickLocale("Option list", "Seçenek listesi", locale);
  }
}
