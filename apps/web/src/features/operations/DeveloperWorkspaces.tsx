import { useEffect, useState, type FormEvent } from "react";

import { useLocale } from "../../i18n";
import {
  ContractApiError,
  type ContractClient,
  type DeveloperAPIKey,
  type DeveloperAPIKeyCreated,
  type DeveloperCatalog,
  type DeveloperSMPPCreated,
  type DeveloperSMPPSystem,
  type DeveloperWebhook,
  type MessagePreviewResponse,
} from "./contract-client";

type LoadState<T> =
  | { readonly status: "loading" }
  | { readonly status: "error"; readonly code: string }
  | { readonly status: "ready"; readonly data: T };

function errorCode(error: unknown, fallback: string): string {
  return error instanceof ContractApiError ? error.code : fallback;
}

function futureLocalDate(days: number): string {
  const value = new Date(Date.now() + days * 86_400_000);
  value.setMinutes(value.getMinutes() - value.getTimezoneOffset());
  return value.toISOString().slice(0, 16);
}

function StatePanel({ state, detail }: { readonly state: "loading" | "empty" | "error" | "permission"; readonly detail?: string }) {
  const { l } = useLocale();
  if (state === "loading") return <p className="state-panel" role="status">{l("Loading secure tenant data…", "Güvenli tenant verisi yükleniyor…")}</p>;
  if (state === "empty") return <p className="state-panel" role="status">{l("No records found for this company.", "Bu firma için kayıt bulunamadı.")}</p>;
  return (
    <p className="state-panel" role="alert">
      <strong>
        {state === "permission"
          ? l("Access denied", "Erişim kapalı")
          : l("Action could not be completed", "İşlem tamamlanamadı")}
      </strong>
      {detail === undefined ? "" : ` — ${detail}`}
    </p>
  );
}

function SecretReveal({ label, value, onDismiss }: { readonly label: string; readonly value: string; readonly onDismiss: () => void }) {
  const { l } = useLocale();
  return (
    <section className="operations-card operations-full" aria-labelledby="one-time-secret-title">
      <h2 id="one-time-secret-title">{l(`One-time ${label}`, `Tek seferlik ${label}`)}</h2>
      <p role="alert">
        {l(
          "This value will not be shown again. Copy it to a secure password manager now.",
          "Bu değer tekrar gösterilmez. Şimdi güvenli bir parola yöneticisine aktarın.",
        )}
      </p>
      <output className="route-context" aria-label={l(`One-time ${label}`, `Tek seferlik ${label}`)}><code>{value}</code></output>
      <button className="secondary-button" type="button" onClick={onDismiss}>{l("Clear from screen", "Ekrandan temizle")}</button>
    </section>
  );
}

export function APIKeysWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const canManage = client.canMutate("iam.api_key.manage") && client.hasPermission("iam.service_account.read");
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<LoadState<{ readonly keys: readonly DeveloperAPIKey[]; readonly catalog?: DeveloperCatalog }>>({ status: "loading" });
  const [serviceAccount, setServiceAccount] = useState("");
  const [cidr, setCIDR] = useState("127.0.0.1/32");
  const [expiresAt, setExpiresAt] = useState(() => futureLocalDate(30));
  const [tenantRead, setTenantRead] = useState(true);
  const [messageRead, setMessageRead] = useState(true);
  const [secret, setSecret] = useState<DeveloperAPIKeyCreated>();
  const [busy, setBusy] = useState(false);
  const [mutationError, setMutationError] = useState("");

  useEffect(() => {
    const controller = new AbortController();
    setState({ status: "loading" });
    Promise.all([
      client.listDeveloperAPIKeys(controller.signal),
      canManage ? client.getDeveloperCatalog(controller.signal) : Promise.resolve(undefined),
    ]).then(([keys, catalog]) => setState({
      status: "ready", data: { keys: keys.items, ...(catalog === undefined ? {} : { catalog }) },
    }))
      .catch((error: unknown) => {
        if (!controller.signal.aborted) setState({ status: "error", code: errorCode(error, "api_key_query_unavailable") });
      });
    return () => controller.abort();
  }, [canManage, client, revision]);

  async function create(event: FormEvent) {
    event.preventDefault();
    const scopes = [tenantRead ? "tenant.read" : undefined, messageRead ? "message.read" : undefined]
      .filter((value): value is "tenant.read" | "message.read" => value !== undefined);
    if (scopes.length === 0) { setMutationError("scope_required"); return; }
    setBusy(true); setMutationError(""); setSecret(undefined);
    try {
      const created = await client.createDeveloperAPIKey({
        service_account_id: serviceAccount, scopes,
        ip_allowlist: cidr.split(/[,\n]/).map((value) => value.trim()).filter(Boolean),
        expires_at: new Date(expiresAt).toISOString(),
      });
      setSecret(created); setRevision((value) => value + 1);
    } catch (error: unknown) { setMutationError(errorCode(error, "api_key_create_unavailable")); }
    finally { setBusy(false); }
  }

  async function revoke(id: string) {
    setBusy(true); setMutationError("");
    try { await client.revokeDeveloperAPIKey(id); setRevision((value) => value + 1); }
    catch (error: unknown) { setMutationError(errorCode(error, "api_key_revoke_unavailable")); }
    finally { setBusy(false); }
  }

  return <>
    {secret !== undefined && <SecretReveal label={l("API key", "API anahtarı")} value={secret.secret} onDismiss={() => setSecret(undefined)} />}
    <section className="operations-card operations-full" aria-labelledby="api-key-create-title">
      <h2 id="api-key-create-title">{l("Create scoped API key", "Dar kapsamlı API anahtarı üret")}</h2>
      {!canManage ? (
        <StatePanel
          state="permission"
          detail={l(
            "Requires iam.api_key.manage and iam.service_account.read.",
            "iam.api_key.manage ve iam.service_account.read gerekir.",
          )}
        />
      ) : (
        <form className="filter-grid" onSubmit={create}>
          <label htmlFor="api-key-account">{l("Service account", "Servis hesabı")}<select id="api-key-account" required value={serviceAccount} onChange={(event) => setServiceAccount(event.target.value)}><option value="">{l("Select", "Seçin")}</option>{state.status === "ready" && state.data.catalog?.service_accounts.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
          <label htmlFor="api-key-cidr">{l("IP allowlist", "IP allowlist")}<input id="api-key-cidr" required value={cidr} onChange={(event) => setCIDR(event.target.value)} aria-describedby="api-key-cidr-help" /></label>
          <p id="api-key-cidr-help" className="field-help">{l("Comma- or newline-separated CIDRs; global /0 ranges are rejected.", "Virgül veya satırla ayrılmış CIDR; dünya geneli /0 kabul edilmez.")}</p>
          <label htmlFor="api-key-expiry">{l("Expiration", "Son kullanım")}<input id="api-key-expiry" type="datetime-local" required value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} /></label>
          <fieldset><legend>{l("Read-only scopes", "Salt-okunur scope")}</legend><label><input type="checkbox" checked={tenantRead} onChange={(event) => setTenantRead(event.target.checked)} /> tenant.read</label><label><input type="checkbox" checked={messageRead} onChange={(event) => setMessageRead(event.target.checked)} /> message.read</label></fieldset>
          <button className="primary-button" type="submit" disabled={busy || serviceAccount === ""}>{busy ? l("Creating…", "Üretiliyor…") : l("Create key with step-up", "Step-up ile anahtar üret")}</button>
        </form>
      )}
      {mutationError !== "" && (
        <StatePanel
          state="error"
          detail={
            mutationError === "scope_required"
              ? l("Select at least one read-only scope.", "En az bir salt-okunur scope seçin.")
              : l(`Error code: ${mutationError}`, `Hata kodu: ${mutationError}`)
          }
        />
      )}
    </section>
    <section className="operations-card operations-full" aria-labelledby="api-key-list-title">
      <h2 id="api-key-list-title">{l("API key metadata", "API anahtarı metadatası")}</h2>
      {state.status === "loading" && <StatePanel state="loading" />}
      {state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
      {state.status === "ready" && state.data.keys.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.keys.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("API keys table", "API anahtarları tablosu")}>
          <table>
            <thead>
              <tr>
                <th scope="col">{l("Prefix", "Prefix")}</th>
                <th scope="col">{l("Service account", "Servis hesabı")}</th>
                <th scope="col">{l("Scopes", "Scope")}</th>
                <th scope="col">{l("IP", "IP")}</th>
                <th scope="col">{l("Status", "Durum")}</th>
                <th scope="col">{l("Action", "İşlem")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.keys.map((key) => (
                <tr key={key.id}>
                  <td><code>{key.visible_prefix}</code></td>
                  <td>{key.service_account_name}</td>
                  <td>{key.scopes.join(", ")}</td>
                  <td>{key.ip_allowlist.join(", ")}</td>
                  <td>{key.revoked_at == null ? l("Active", "Etkin") : l("Revoked", "İptal")}</td>
                  <td>
                    <button
                      className="secondary-button"
                      type="button"
                      disabled={!canManage || busy || key.revoked_at != null}
                      onClick={() => void revoke(key.id)}
                    >
                      {l("Revoke", "İptal et")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  </>;
}

export function WebhooksWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const canManage = client.canMutate("messaging.webhook.manage");
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<LoadState<readonly DeveloperWebhook[]>>({ status: "loading" });
  const [busy, setBusy] = useState("");
  const [notice, setNotice] = useState("");
  useEffect(() => { const controller = new AbortController(); setState({ status: "loading" }); client.listDeveloperWebhooks(controller.signal)
    .then((page) => setState({ status: "ready", data: page.items })).catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: errorCode(error, "webhook_query_unavailable") }); }); return () => controller.abort(); }, [client, revision]);
  async function disable(id: string) { setBusy(id); setNotice(""); try { await client.disableDeveloperWebhook(id); setRevision((value) => value + 1); } catch (error: unknown) { setNotice(errorCode(error, "webhook_disable_unavailable")); } finally { setBusy(""); } }
  return (
    <section className="operations-card operations-full" aria-labelledby="webhook-list-title">
      <h2 id="webhook-list-title">{l("Webhook endpoints and delivery summary", "Webhook hedefleri ve teslimat özeti")}</h2>
      {!canManage && (
        <StatePanel
          state="permission"
          detail={l(
            "List is visible; disabling requires messaging.webhook.manage.",
            "Liste görünür; devre dışı bırakma için messaging.webhook.manage gerekir.",
          )}
        />
      )}
      {notice !== "" && <StatePanel state="error" detail={l(`Error code: ${notice}`, `Hata kodu: ${notice}`)} />}
      {state.status === "loading" && <StatePanel state="loading" />}
      {state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
      {state.status === "ready" && state.data.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("Webhook endpoints table", "Webhook hedefleri tablosu")}>
          <table>
            <thead>
              <tr>
                <th scope="col">{l("HTTPS target", "HTTPS hedef")}</th>
                <th scope="col">{l("Events", "Olaylar")}</th>
                <th scope="col">{l("Status", "Durum")}</th>
                <th scope="col">{l("Succeeded / DLQ", "Başarılı / DLQ")}</th>
                <th scope="col">{l("Last error", "Son hata")}</th>
                <th scope="col">{l("Action", "İşlem")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.map((hook) => (
                <tr key={hook.id}>
                  <td>{hook.endpoint_url}</td>
                  <td>{hook.subscribed_events.join(", ")}</td>
                  <td>{hook.status}</td>
                  <td>{hook.delivery_counts.succeeded} / {hook.delivery_counts.dlq}</td>
                  <td>{hook.last_error_code ?? "—"}</td>
                  <td>
                    <button
                      className="secondary-button"
                      type="button"
                      disabled={!canManage || hook.status !== "verified" || busy !== ""}
                      onClick={() => void disable(hook.id)}
                    >
                      {busy === hook.id ? l("Disabling…", "Kapatılıyor…") : l("Disable with step-up", "Step-up ile kapat")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="dependency-note">
        {l(
          "Secret references and signing keys never enter this read model. Creation and rotation remain disabled until the secret-store port is added to the contract.",
          "Secret referansı ve imza anahtarı bu read modeline hiçbir zaman girmez. Oluşturma/rotasyon secret-store portu sözleşmeye eklenene kadar kapalıdır.",
        )}
      </p>
    </section>
  );
}

export function SMPPWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const canManage = client.canMutate("iam.service_account.manage");
  const [revision, setRevision] = useState(0);
  const [state, setState] = useState<LoadState<{ readonly systems: readonly DeveloperSMPPSystem[]; readonly catalog?: DeveloperCatalog }>>({ status: "loading" });
  const [serviceAccount, setServiceAccount] = useState(""); const [brand, setBrand] = useState(""); const [header, setHeader] = useState("");
  const [systemId, setSystemId] = useState(""); const [cidr, setCIDR] = useState("127.0.0.1/32"); const [expiresAt, setExpiresAt] = useState(() => futureLocalDate(30));
  const [secret, setSecret] = useState<DeveloperSMPPCreated>(); const [busy, setBusy] = useState(false); const [notice, setNotice] = useState("");
  useEffect(() => { const controller = new AbortController(); setState({ status: "loading" }); Promise.all([client.listDeveloperSMPP(controller.signal), canManage ? client.getDeveloperCatalog(controller.signal) : Promise.resolve(undefined)])
    .then(([systems, catalog]) => setState({ status: "ready", data: { systems: systems.items, ...(catalog === undefined ? {} : { catalog }) } })).catch((error: unknown) => { if (!controller.signal.aborted) setState({ status: "error", code: errorCode(error, "smpp_query_unavailable") }); }); return () => controller.abort(); }, [canManage, client, revision]);
  async function create(event: FormEvent) { event.preventDefault(); setBusy(true); setNotice(""); setSecret(undefined); try { const result = await client.createDeveloperSMPP({ service_account_id: serviceAccount, system_id: systemId, brand_id: brand, ip_allowlist: cidr.split(/[,\n]/).map((value) => value.trim()).filter(Boolean), allowed_classes: ["transactional", "otp"], max_tps: 100, max_binds: 2, window_size: 20, expires_at: new Date(expiresAt).toISOString(), sender_header_ids: [header] }); setSecret(result); setRevision((value) => value + 1); } catch (error: unknown) { setNotice(errorCode(error, "smpp_create_unavailable")); } finally { setBusy(false); } }
  async function rotate(id: string) { setBusy(true); setNotice(""); setSecret(undefined); try { setSecret(await client.rotateDeveloperSMPP(id)); setRevision((value) => value + 1); } catch (error: unknown) { setNotice(errorCode(error, "smpp_rotate_unavailable")); } finally { setBusy(false); } }
  return <>
    {secret !== undefined && <SecretReveal label={l("SMPP password", "SMPP parolası")} value={secret.password} onDismiss={() => setSecret(undefined)} />}
    <section className="operations-card operations-full" aria-labelledby="smpp-create-title">
      <h2 id="smpp-create-title">{l("Create SMPP credentials", "SMPP kimlik bilgisi üret")}</h2>
      {!canManage ? (
        <StatePanel state="permission" detail={l("Requires iam.service_account.manage.", "iam.service_account.manage gerekir.")} />
      ) : (
        <form className="filter-grid" onSubmit={create}>
          <label htmlFor="smpp-account">{l("Service account", "Servis hesabı")}<select id="smpp-account" required value={serviceAccount} onChange={(event) => setServiceAccount(event.target.value)}><option value="">{l("Select", "Seçin")}</option>{state.status === "ready" && state.data.catalog?.service_accounts.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
          <label htmlFor="smpp-brand">{l("Brand", "Marka")}<select id="smpp-brand" required value={brand} onChange={(event) => setBrand(event.target.value)}><option value="">{l("Select", "Seçin")}</option>{state.status === "ready" && state.data.catalog?.brands.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}</select></label>
          <label htmlFor="smpp-header">{l("Approved sender ID", "Onaylı başlık")}<select id="smpp-header" required value={header} onChange={(event) => setHeader(event.target.value)}><option value="">{l("Select", "Seçin")}</option>{state.status === "ready" && state.data.catalog?.sender_headers.map((item) => <option key={item.id} value={item.id}>{item.display_value}</option>)}</select></label>
          <label htmlFor="smpp-system-id">system_id<input id="smpp-system-id" required pattern="[a-z0-9][a-z0-9._-]{2,15}" value={systemId} onChange={(event) => setSystemId(event.target.value.toLowerCase())} /></label>
          <label htmlFor="smpp-cidr">{l("IP allowlist", "IP allowlist")}<input id="smpp-cidr" required value={cidr} onChange={(event) => setCIDR(event.target.value)} /></label>
          <label htmlFor="smpp-expiry">{l("Expiration", "Son kullanım")}<input id="smpp-expiry" type="datetime-local" required value={expiresAt} onChange={(event) => setExpiresAt(event.target.value)} /></label>
          <button className="primary-button" type="submit" disabled={busy || serviceAccount === "" || brand === "" || header === ""}>
            {busy ? l("Creating…", "Üretiliyor…") : l("Create SMPP with step-up", "Step-up ile SMPP üret")}
          </button>
        </form>
      )}
      {notice !== "" && <StatePanel state="error" detail={l(`Error code: ${notice}`, `Hata kodu: ${notice}`)} />}
    </section>
    <section className="operations-card operations-full" aria-labelledby="smpp-list-title">
      <h2 id="smpp-list-title">{l("SMPP systems", "SMPP sistemleri")}</h2>
      {state.status === "loading" && <StatePanel state="loading" />}
      {state.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
      {state.status === "ready" && state.data.systems.length === 0 && <StatePanel state="empty" />}
      {state.status === "ready" && state.data.systems.length > 0 && (
        <div className="table-scroll" tabIndex={0} aria-label={l("SMPP systems table", "SMPP sistemleri tablosu")}>
          <table>
            <thead>
              <tr>
                <th scope="col">system_id</th>
                <th scope="col">{l("Service account", "Servis hesabı")}</th>
                <th scope="col">{l("IP", "IP")}</th>
                <th scope="col">{l("TPS / bind / window", "TPS / bind / window")}</th>
                <th scope="col">{l("Status", "Durum")}</th>
                <th scope="col">{l("Action", "İşlem")}</th>
              </tr>
            </thead>
            <tbody>
              {state.data.systems.map((system) => (
                <tr key={system.id}>
                  <td><code>{system.system_id}</code></td>
                  <td>{system.service_account_name}</td>
                  <td>{system.ip_allowlist.join(", ")}</td>
                  <td>{system.max_tps} / {system.max_binds} / {system.window_size}</td>
                  <td>{system.status}</td>
                  <td>
                    <button
                      className="secondary-button"
                      type="button"
                      disabled={!canManage || busy || system.status === "revoked"}
                      onClick={() => void rotate(system.id)}
                    >
                      {l("Rotate with step-up", "Step-up ile döndür")}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  </>;
}

export function SandboxWorkspace({ client }: { readonly client: ContractClient }) {
  const { l } = useLocale();
  const [brand, setBrand] = useState(""); const [header, setHeader] = useState(""); const [body, setBody] = useState(""); const [recipient, setRecipient] = useState("");
  const [state, setState] = useState<LoadState<MessagePreviewResponse> | undefined>();
  async function preview(event: FormEvent) { event.preventDefault(); setState({ status: "loading" }); try { setState({ status: "ready", data: await client.previewMessage({ brand_id: brand, header_id: header, message_class: "transactional", body, recipients: [{ msisdn: recipient }], duplicate_policy: "prefer_no_duplicate" }) }); } catch (error: unknown) { setState({ status: "error", code: errorCode(error, "sandbox_preview_unavailable") }); } }
  return <>
    <section className="operations-card operations-full" aria-labelledby="sandbox-title">
      <h2 id="sandbox-title">{l("Server preview without carrier dispatch", "Sağlayıcıya çıkmadan sunucu önizlemesi")}</h2>
      <form className="filter-grid" onSubmit={preview}>
        <label htmlFor="sandbox-brand">{l("Brand UUID", "Marka UUID")}<input id="sandbox-brand" required value={brand} onChange={(event) => setBrand(event.target.value)} /></label>
        <label htmlFor="sandbox-header">{l("Approved sender ID UUID", "Onaylı başlık UUID")}<input id="sandbox-header" required value={header} onChange={(event) => setHeader(event.target.value)} /></label>
        <label htmlFor="sandbox-recipient">{l("Test recipient (E.164)", "Test alıcısı (E.164)")}<input id="sandbox-recipient" required inputMode="tel" value={recipient} onChange={(event) => setRecipient(event.target.value)} /></label>
        <label htmlFor="sandbox-body">{l("Message text", "Mesaj metni")}<textarea id="sandbox-body" required maxLength={2000} value={body} onChange={(event) => setBody(event.target.value)} /></label>
        <button className="primary-button" type="submit">{l("Preview on server", "Sunucuda önizle")}</button>
      </form>
      <p className="dependency-note">
        {l(
          "This operation does not accept messages, reserve balance, or call any carrier.",
          "Bu işlem mesaj kabul etmez, bakiye ayırmaz ve sağlayıcı çağırmaz.",
        )}
      </p>
    </section>
    {state?.status === "loading" && <StatePanel state="loading" />}
    {state?.status === "error" && <StatePanel state="error" detail={l(`Error code: ${state.code}`, `Hata kodu: ${state.code}`)} />}
    {state?.status === "ready" && (
      <section className="operations-card operations-full" aria-labelledby="sandbox-result-title">
        <h2 id="sandbox-result-title">{l("Canonical preview result", "Canonical önizleme sonucu")}</h2>
        <dl className="metric-grid">
          <div><dt>{l("Policy", "Politika")}</dt><dd>{state.data.policy_version}</dd></div>
          <div><dt>{l("Accepted", "Kabul")}</dt><dd>{state.data.accepted_count}</dd></div>
          <div><dt>{l("Rejected", "Red")}</dt><dd>{state.data.rejected_count}</dd></div>
          <div><dt>{l("Estimate", "Tahmin")}</dt><dd>{state.data.estimated_total.amount} {state.data.estimated_total.currency}</dd></div>
        </dl>
      </section>
    )}
  </>;
}

export function DeveloperDocsWorkspace() {
  const { l } = useLocale();
  return (
    <section className="operations-card operations-full" aria-labelledby="developer-contracts-title">
      <h2 id="developer-contracts-title">{l("Machine-readable contracts", "Makinece okunabilir sözleşmeler")}</h2>
      <p>
        {l(
          "Published files are canonical sources built under release checksums.",
          "Yayınlanan dosyalar bu release ile checksum altında build edilen canonical kaynaklardır.",
        )}
      </p>
      <ul className="documentation-steps">
        <li><a href="/contracts/openapi/public-v1.yaml" target="_blank" rel="noreferrer">{l("Open REST OpenAPI 3.1 contract", "REST OpenAPI 3.1 sözleşmesini aç")}</a></li>
        <li><a href="/contracts/asyncapi/platform-events-v1.yaml" target="_blank" rel="noreferrer">{l("Open Events AsyncAPI contract", "Olay AsyncAPI sözleşmesini aç")}</a></li>
        <li><a href="/contracts/webhooks/customer-webhook.v1.schema.json" target="_blank" rel="noreferrer">{l("Open Customer Webhook schema", "Müşteri webhook şemasını aç")}</a></li>
      </ul>
      <p className="dependency-note">
        {l(
          "Idempotency-Key is required on mutations, X-Tenant-ID selects the tenant, and CSRF protection applies to cookie sessions. Secrets are revealed only once in create/rotate responses.",
          "Mutasyonlarda Idempotency-Key, tenant seçiminde X-Tenant-ID ve cookie oturumunda CSRF zorunludur. Secret değerleri yalnız create/rotate yanıtında bir kez görünür.",
        )}
      </p>
    </section>
  );
}
