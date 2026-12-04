import { useState, type FormEvent } from "react";

import { useLocale } from "../../i18n";
import {
  Phase2ApiClient,
  type ImportErrorItem,
  type ImportJob,
  type ImportMetadata,
  type ImportPreviewRow,
} from "../onboarding/api-client";
import {
  Phase2PageAccess,
  mutationAvailable,
  safeAPIErrorCode,
} from "../onboarding/Phase2PageAccess";

interface LocalizedMessage {
  readonly en: string;
  readonly tr: string;
}

export function ImportsPage() {
  const { l } = useLocale();
  return (
    <>
      <p className="eyebrow">
        {l("Import from scanned object", "Taranmış nesneden içe aktarım")}
      </p>
      <h1>{l("Contact imports", "Kişi içe aktarımları")}</h1>
      <p className="page-description">
        {l(
          "Map columns from a verified clean CSV/XLSX object, preview the first 100 rows masked, and track job status using PII-free counters and error codes.",
          "Temizliği doğrulanmış CSV/XLSX nesnesinin kolonlarını eşleyin, ilk 100 satırı maskeli önizleyin ve iş durumunu PII içermeyen sayaç/hata kodlarıyla takip edin.",
        )}
      </p>
      <Phase2PageAccess permission="contacts.import">
        {(client) => <ImportsWorkspace client={client} />}
      </Phase2PageAccess>
    </>
  );
}

function ImportsWorkspace({ client }: { readonly client: Phase2ApiClient }) {
  const { l, locale } = useLocale();
  const [format, setFormat] = useState<"csv" | "xlsx">("csv");
  const [msisdnColumn, setMSISDNColumn] = useState(0);
  const [firstNameColumn, setFirstNameColumn] = useState(-1);
  const [lastNameColumn, setLastNameColumn] = useState(-1);
  const [hasHeader, setHasHeader] = useState(true);
  const [duplicatePolicy, setDuplicatePolicy] =
    useState<"skip" | "update" | "reject">("skip");
  const [preview, setPreview] = useState<readonly ImportPreviewRow[]>([]);
  const [sourceObjectId, setSourceObjectId] = useState("");
  const [importId, setImportId] = useState("");
  const [job, setJob] = useState<ImportJob>();
  const [errors, setErrors] = useState<readonly ImportErrorItem[]>([]);
  const [message, setMessage] = useState<LocalizedMessage | null>(null);
  const [busy, setBusy] = useState(false);
  const canImport = mutationAvailable(client, "contacts.import");
  const messageText = message === null ? "" : l(message.en, message.tr);

  const metadata: ImportMetadata = {
    format,
    mapping: {
      msisdn: msisdnColumn,
      first_name: firstNameColumn,
      last_name: lastNameColumn,
      custom: {},
    },
    duplicate_policy: duplicatePolicy,
    has_header: hasHeader,
  };

  async function previewFile(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sourceObjectId === "") {
      setMessage({
        en: "Enter a clean source object UUID to preview.",
        tr: "Önizleme için temiz kaynak nesne UUID'sini girin.",
      });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      const response = await client.previewImport(sourceObjectId, metadata);
      setPreview(response.rows);
      setMessage({
        en: "Masked preview is ready.",
        tr: "Maskeli önizleme hazır.",
      });
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to load preview: ${code}`,
        tr: `Önizleme alınamadı: ${code}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function createJob(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    try {
      const created = await client.createImport(sourceObjectId, format);
      setJob(created);
      setImportId(created.id);
      setMessage({
        en: "Import job created.",
        tr: "İçe aktarım işi oluşturuldu.",
      });
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to create job: ${code}`,
        tr: `İş oluşturulamadı: ${code}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function runJob() {
    if (importId === "") {
      setMessage({
        en: "Enter a job UUID to run.",
        tr: "Çalıştırmak için iş UUID'sini girin.",
      });
      return;
    }
    setBusy(true);
    try {
      const result = await client.runImport(importId, metadata);
      setMessage({
        en: `${result.accepted_rows} rows accepted, ${result.rejected_rows} rows rejected, ${result.duplicate_rows} duplicates.`,
        tr: `${result.accepted_rows} satır kabul, ${result.rejected_rows} satır ret, ${result.duplicate_rows} tekrar.`,
      });
      await loadJob();
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Import failed: ${code}`,
        tr: `İçe aktarım tamamlanamadı: ${code}`,
      });
    } finally {
      setBusy(false);
    }
  }

  async function loadJob() {
    if (importId === "") {
      return;
    }
    try {
      const [loadedJob, loadedErrors] = await Promise.all([
        client.getImport(importId),
        client.listImportErrors(importId),
      ]);
      setJob(loadedJob);
      setErrors(loadedErrors.items);
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to load job status: ${code}`,
        tr: `İş durumu alınamadı: ${code}`,
      });
    }
  }

  async function cancelJob() {
    if (importId === "") {
      return;
    }
    try {
      setJob(await client.cancelImport(importId));
      setMessage({
        en: "Import job canceled.",
        tr: "İçe aktarım işi iptal edildi.",
      });
    } catch (error: unknown) {
      const code = safeAPIErrorCode(error);
      setMessage({
        en: `Failed to cancel job: ${code}`,
        tr: `İş iptal edilemedi: ${code}`,
      });
    }
  }

  return (
    <div className="phase2-layout">
      <section className="phase2-card">
        <h2>
          {l("1. Clean source object & column mapping", "1. Temiz kaynak nesne ve kolon eşleme")}
        </h2>
        <p>
          {locale === "tr" ? (
            <>
              Dosyayı önce imzalı yükleme akışıyla <code>imports-quarantine/imports</code>
              {" "}konumuna yükleyin. Yalnız <code>available/clean</code> durumuna
              ulaşan kaynak nesne UUID&apos;si önizlenebilir ve içe aktarılabilir. Bu ekran
              dosya byte&apos;larını yüklemez veya yeniden göndermez.
            </>
          ) : (
            <>
              Upload the file first via the signed upload flow to{" "}
              <code>imports-quarantine/imports</code>. Only a source object UUID that has
              reached <code>available/clean</code> status can be previewed and imported.
              This screen never uploads or re-sends raw file bytes.
            </>
          )}
        </p>
        <form className="phase2-form" onSubmit={previewFile}>
          <label>
            {l("Clean source object UUID", "Temiz kaynak nesne UUID")}
            <input
              required
              value={sourceObjectId}
              onChange={(event) => {
                setSourceObjectId(event.target.value);
                setPreview([]);
              }}
            />
          </label>
          <label>
            {l("Source format", "Kaynak formatı")}
            <select
              value={format}
              onChange={(event) => {
                setFormat(event.target.value as "csv" | "xlsx");
                setPreview([]);
              }}
            >
              <option value="csv">CSV</option>
              <option value="xlsx">XLSX</option>
            </select>
          </label>
          <div className="column-grid">
            <label>
              {l("Phone column", "Telefon kolonu")}
              <input min={0} max={255} type="number" value={msisdnColumn} onChange={(event) => setMSISDNColumn(event.target.valueAsNumber)} />
            </label>
            <label>
              {l("First name column (-1 none)", "Ad kolonu (-1 yok)")}
              <input min={-1} max={255} type="number" value={firstNameColumn} onChange={(event) => setFirstNameColumn(event.target.valueAsNumber)} />
            </label>
            <label>
              {l("Last name column (-1 none)", "Soyad kolonu (-1 yok)")}
              <input min={-1} max={255} type="number" value={lastNameColumn} onChange={(event) => setLastNameColumn(event.target.valueAsNumber)} />
            </label>
          </div>
          <label>
            {l("Duplicate policy", "Tekrar politikası")}
            <select value={duplicatePolicy} onChange={(event) =>
              setDuplicatePolicy(event.target.value as "skip" | "update" | "reject")}
            >
              <option value="skip">{l("Skip", "Atla")}</option>
              <option value="update">{l("Update", "Güncelle")}</option>
              <option value="reject">{l("Reject", "Reddet")}</option>
            </select>
          </label>
          <label className="inline-choice">
            <input checked={hasHeader} type="checkbox" onChange={(event) => setHasHeader(event.target.checked)} />
            {l("First row is a column header", "İlk satır kolon başlığıdır")}
          </label>
          <button className="primary-button" disabled={!canImport || busy || sourceObjectId === ""}>
            {l("Masked preview", "Maskeli önizleme")}
          </button>
        </form>
      </section>

      <section className="phase2-card">
        <h2>{l("2. Persistent job & execution", "2. Kalıcı iş ve çalıştırma")}</h2>
        <form className="phase2-form" onSubmit={createJob}>
          <button className="secondary-button" disabled={!canImport || busy || sourceObjectId === ""}>
            {l("Create job", "İş oluştur")}
          </button>
        </form>
        <label className="standalone-field">
          {l("Job UUID", "İş UUID")}
          <input value={importId} onChange={(event) => setImportId(event.target.value)} />
        </label>
        <div className="button-row">
          <button className="primary-button" disabled={!canImport || busy || importId === ""} type="button" onClick={() => void runJob()}>
            {l("Run import", "İçe aktar")}
          </button>
          <button className="secondary-button" disabled={busy || importId === ""} type="button" onClick={() => void loadJob()}>
            {l("Refresh status", "Durumu yenile")}
          </button>
          <button className="text-button" disabled={!canImport || busy || importId === ""} type="button" onClick={() => void cancelJob()}>
            {l("Cancel", "İptal et")}
          </button>
        </div>
        {job !== undefined && (
          <dl className="metric-grid">
            <div><dt>{l("Status", "Durum")}</dt><dd>{job.status}</dd></div>
            <div><dt>{l("Total", "Toplam")}</dt><dd>{job.total_rows}</dd></div>
            <div><dt>{l("Accepted", "Kabul")}</dt><dd>{job.accepted_rows}</dd></div>
            <div><dt>{l("Rejected", "Ret")}</dt><dd>{job.rejected_rows}</dd></div>
          </dl>
        )}
      </section>

      <section className="phase2-card">
        <h2>{l("Masked preview", "Maskeli önizleme")}</h2>
        {preview.length === 0 ? (
          <p className="phase2-empty">{l("No preview yet.", "Henüz önizleme yok.")}</p>
        ) : (
          <ul className="record-list compact">
            {preview.map((row) => (
              <li key={row.row}>
                <strong>{l("Row", "Satır")} {row.row}</strong>
                <span>{row.masked_msisdn ?? row.error_code ?? l("invalid", "geçersiz")}</span>
                <span className={`status-pill ${row.valid ? "status-approved" : "status-rejected"}`}>
                  {row.valid ? l("valid", "geçerli") : l("invalid", "hatalı")}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="phase2-card">
        <h2>{l("PII-free row errors", "PII içermeyen satır hataları")}</h2>
        {errors.length === 0 ? (
          <p className="phase2-empty">{l("No recorded row errors.", "Kayıtlı satır hatası yok.")}</p>
        ) : (
          <ul className="record-list compact">
            {errors.map((item) => (
              <li key={item.id}>
                <strong>{l("Row", "Satır")} {item.row}</strong>
                <span>{item.column ?? l("general", "genel")}</span>
                <code>{item.code}</code>
              </li>
            ))}
          </ul>
        )}
      </section>
      {messageText !== "" && <p className="phase2-message phase2-span" role="status">{messageText}</p>}
    </div>
  );
}
