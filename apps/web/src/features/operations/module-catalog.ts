import { getActiveLocale, type SupportedLocale } from "../../i18n";
import type { RouteId } from "../../routes/manifest";

export type ModuleMode =
  | "collection"
  | "workflow"
  | "documentation"
  | "security"
  | "operations";

export type AdminReviewKind = "application" | "header" | "domain";

export interface DangerousAction {
  readonly label: string;
  readonly confirmation: string;
  readonly needsFourEyes: boolean;
  readonly needsDuration: boolean;
}

export interface ModuleDefinition {
  readonly eyebrow: string;
  readonly description: string;
  readonly resourceName: string;
  readonly mode: ModuleMode;
  readonly requiredPermissions: readonly string[];
  readonly capabilities: readonly string[];
  readonly filters?: readonly string[];
  readonly columns?: readonly string[];
  readonly supportsCursor?: boolean;
  readonly supportsExport?: boolean;
  readonly supportsSavedViews?: boolean;
  readonly backendDependency: string;
  readonly eventChannels?: readonly string[];
  readonly dangerousAction?: DangerousAction;
  readonly adminReview?: AdminReviewKind;
}

type ExistingRouteId =
  | "login"
  | "onboarding"
  | "dashboard"
  | "quick-send"
  | "contacts"
  | "lists"
  | "imports"
  | "headers"
  | "domain-settings";

export type OperationalRouteId = Exclude<RouteId, ExistingRouteId>;

interface ModuleLocaleCopy {
  readonly eyebrow: string;
  readonly description: string;
  readonly resourceName: string;
  readonly capabilities: readonly string[];
  readonly backendDependency: string;
}

interface BilingualModuleSpec {
  readonly kind: "collection" | "workflow";
  readonly requiredPermissions: readonly string[];
  readonly en: ModuleLocaleCopy;
  readonly tr: ModuleLocaleCopy;
  readonly extra: Partial<ModuleDefinition>;
}

function collection(
  requiredPermissions: readonly string[],
  en: ModuleLocaleCopy,
  tr: ModuleLocaleCopy,
  extra: Partial<ModuleDefinition> = {},
): BilingualModuleSpec {
  return { kind: "collection", requiredPermissions, en, tr, extra };
}

function workflow(
  requiredPermissions: readonly string[],
  en: ModuleLocaleCopy,
  tr: ModuleLocaleCopy,
  extra: Partial<ModuleDefinition> = {},
): BilingualModuleSpec {
  return { kind: "workflow", requiredPermissions, en, tr, extra };
}

function materializeModule(
  spec: BilingualModuleSpec,
  locale: SupportedLocale,
): ModuleDefinition {
  const copy = locale === "tr" ? spec.tr : spec.en;
  if (spec.kind === "collection") {
    return {
      eyebrow: copy.eyebrow,
      description: copy.description,
      resourceName: copy.resourceName,
      mode: "collection",
      requiredPermissions: spec.requiredPermissions,
      capabilities: copy.capabilities,
      filters: locale === "tr"
        ? ["Arama", "Durum", "Başlangıç", "Bitiş"]
        : ["Search", "Status", "Start", "End"],
      columns: locale === "tr"
        ? ["Kimlik", "Durum", "Oluşturulma", "Güncellenme"]
        : ["ID", "Status", "Created", "Updated"],
      supportsCursor: true,
      supportsExport: true,
      supportsSavedViews: true,
      backendDependency: copy.backendDependency,
      ...spec.extra,
    };
  }
  return {
    eyebrow: copy.eyebrow,
    description: copy.description,
    resourceName: copy.resourceName,
    mode: "workflow",
    requiredPermissions: spec.requiredPermissions,
    capabilities: copy.capabilities,
    backendDependency: copy.backendDependency,
    ...spec.extra,
  };
}

/**
 * Exhaustive bilingual catalog for every operational route without its own
 * standalone page component. backendDependency reflects actual product status;
 * the frontend must never present synthetic records as live data.
 */
const bilingualModules = {
  "auth-mfa": workflow(
    [],
    {
      eyebrow: "Identity security",
      description: "Completes second-factor verification with the secure session provider.",
      resourceName: "MFA verification",
      capabilities: ["Supabase TOTP factor", "Challenge/verify", "AAL2 session exchange"],
      backendDependency: "Supabase Auth factor/challenge/verify endpoint flow and the AAL2 BFF session gate are live.",
    },
    {
      eyebrow: "Kimlik güvenliği",
      description: "İkinci faktör doğrulama kodunu güvenli oturum sağlayıcısıyla tamamlar.",
      resourceName: "MFA doğrulaması",
      capabilities: ["Supabase TOTP faktörü", "Challenge/verify", "AAL2 session exchange"],
      backendDependency: "Supabase Auth factor/challenge/verify endpoint akışı ve AAL2 BFF session kapısı canlıdır.",
    },
    { mode: "security" },
  ),
  "auth-esign": workflow(
    ["auth.esign.read"],
    {
      eyebrow: "Identity security",
      description: "Verifies the scope and remaining lifetime of an e-signature session.",
      resourceName: "e-sign session",
      capabilities: ["Read-only session metadata", "Expiration", "Revocation status", "Production fail-closed"],
      backendDependency: "GET /v1/sessions/esign OpenAPI endpoint is live; challenge/verify mutations remain intentionally closed without auth-review approval.",
    },
    {
      eyebrow: "Kimlik güvenliği",
      description: "E-imza oturumunun kapsamını ve kalan süresini doğrular.",
      resourceName: "E-imza oturumu",
      capabilities: ["Salt-okunur oturum metadatası", "Süre sonu", "İptal durumu", "Production fail-closed"],
      backendDependency: "GET /v1/sessions/esign OpenAPI endpoint'i canlıdır; auth-review onayı olmayan challenge/verify mutasyonu bilinçli olarak açılmaz.",
    },
    { mode: "security" },
  ),
  campaigns: collection(
    ["campaigns.read"],
    {
      eyebrow: "Messaging",
      description: "Tracks campaigns with status, scheduling, and eligibility outcomes.",
      resourceName: "campaign",
      capabilities: ["Draft and scheduled campaigns", "Cancel/retry", "Partial results"],
      backendDependency: "Campaign list, detail, and control endpoints are wired to the live screen; async export awaits a dedicated contract endpoint.",
    },
    {
      eyebrow: "Gönderim",
      description: "Kampanyaları durum, zamanlama ve uygunluk sonucuyla izler.",
      resourceName: "kampanya",
      capabilities: ["Taslak ve zamanlanmış kampanyalar", "İptal/tekrar deneme", "Kısmi sonuç"],
      backendDependency: "Kampanya liste/detail/control uçları canlı ekrana bağlıdır; async export için ayrı sözleşmeli endpoint bekleniyor.",
    },
    { eventChannels: ["messagesAccepted", "messagesDispatch", "deliveriesReceived"] },
  ),
  "campaign-new": workflow(
    ["campaigns.manage"],
    {
      eyebrow: "Messaging",
      description: "Combines audience, template, schedule, and compliance summary in a single verifiable flow.",
      resourceName: "campaign draft",
      capabilities: ["Audience", "Template", "Final preview", "Cost", "Scheduling"],
      backendDependency: "Campaign create, server-side recipient snapshot finalize, review, and schedule endpoints are wired to the live screen.",
    },
    {
      eyebrow: "Gönderim",
      description: "Alıcı, şablon, zamanlama ve compliance özetini tek doğrulanabilir akışta toplar.",
      resourceName: "kampanya taslağı",
      capabilities: ["Hedef kitle", "Şablon", "Final önizleme", "Maliyet", "Zamanlama"],
      backendDependency: "Kampanya create, server-side recipient snapshot finalize, review ve schedule uçları canlı ekrana bağlıdır.",
    },
  ),
  "campaign-detail": workflow(
    ["campaigns.read"],
    {
      eyebrow: "Messaging",
      description: "Shows the immutable identity, progress, and delivery summary of a single campaign.",
      resourceName: "campaign detail",
      capabilities: ["State history", "Partial acceptance", "Delivery", "Cost"],
      backendDependency: "Campaign detail, snapshot-finalize/summary, and control endpoints are wired to the live screen; recipient-level data is never exposed on this surface.",
    },
    {
      eyebrow: "Gönderim",
      description: "Tek kampanyanın immutable kimliği, ilerlemesi ve teslimat özetini gösterir.",
      resourceName: "kampanya ayrıntısı",
      capabilities: ["Durum geçmişi", "Kısmi kabul", "Teslimat", "Maliyet"],
      backendDependency: "Kampanya detail, snapshot-finalize/summary ve control uçları canlı ekrana bağlıdır; recipient düzeyi veri bu yüzeyde gösterilmez.",
    },
  ),
  templates: collection(
    ["templates.read"],
    {
      eyebrow: "Content",
      description: "Manages message templates with approval status and version history.",
      resourceName: "template",
      capabilities: ["Variable schema", "Content version", "Approval", "Archiving"],
      backendDependency: "Template create, version, and four-eyes approval endpoints are wired to the live screen; no public endpoint exists for archiving.",
    },
    {
      eyebrow: "İçerik",
      description: "Onay durumu ve sürümüyle mesaj şablonlarını yönetir.",
      resourceName: "şablon",
      capabilities: ["Değişken şeması", "İçerik sürümü", "Onay", "Arşivleme"],
      backendDependency: "Şablon create/version/dört-göz approval uçları canlı ekrana bağlıdır; arşivleme için public endpoint bulunmuyor.",
    },
  ),
  segments: collection(
    ["segments.read"],
    {
      eyebrow: "Audience",
      description: "Displays dynamic segment rules and estimated contact counts.",
      resourceName: "segment",
      capabilities: ["Rule editor", "Live preview", "Contact count", "Versioning"],
      backendDependency: "Segment create, version, and live estimate endpoints are wired to the bounded-AST editor; encrypted custom-field estimates fail closed.",
    },
    {
      eyebrow: "Hedef kitle",
      description: "Dinamik segment kurallarını ve tahmini kişi sayısını gösterir.",
      resourceName: "segment",
      capabilities: ["Kural editörü", "Anlık önizleme", "Kişi sayımı", "Sürüm"],
      backendDependency: "Segment create/version/gerçek estimate uçları canlı bounded-AST editörüne bağlıdır; şifreli custom-field estimate fail-closed kalır.",
    },
  ),
  messages: collection(
    ["messages.read"],
    {
      eyebrow: "Message monitoring",
      description: "Searches the message lifecycle by canonical state and masked recipient.",
      resourceName: "message",
      capabilities: ["Canonical state", "Masked recipient", "Provider detail", "Delivery"],
      backendDependency: "GET /v1/messages is wired to the live query and cursor screen; async export awaits a dedicated contract endpoint.",
    },
    {
      eyebrow: "Mesaj izleme",
      description: "Mesaj yaşam döngüsünü canonical durum ve maskeli alıcıyla arar.",
      resourceName: "mesaj",
      capabilities: ["Canonical durum", "Maskeli alıcı", "Provider ayrıntısı", "Teslimat"],
      backendDependency: "GET /v1/messages canlı query ve cursor ekranına bağlıdır; async export için ayrı sözleşmeli endpoint bekleniyor.",
    },
    { eventChannels: ["messagesAccepted", "deliveriesReceived"] },
  ),
  "message-detail": workflow(
    ["messages.read"],
    {
      eyebrow: "Message monitoring",
      description: "Displays the acceptance, dispatch, and delivery timeline of a single message.",
      resourceName: "message detail",
      capabilities: ["State timeline", "DLR", "Cost", "Technical provider code"],
      backendDependency: "Message detail and event read-model endpoints are wired to the live canonical timeline.",
    },
    {
      eyebrow: "Mesaj izleme",
      description: "Tek mesajın kabul, dispatch ve delivery zaman çizelgesini gösterir.",
      resourceName: "mesaj ayrıntısı",
      capabilities: ["Durum zaman çizelgesi", "DLR", "Maliyet", "Teknik provider kodu"],
      backendDependency: "Mesaj detail ve event read-model uçları canlı canonical zaman çizelgesine bağlıdır.",
    },
    { eventChannels: ["messagesAccepted", "messagesDispatch", "deliveriesReceived"] },
  ),
  consents: collection(
    ["compliance.consent.read"],
    {
      eyebrow: "Compliance",
      description: "Tracks consent, opt-out, and suppression statuses with source evidence.",
      resourceName: "consent record",
      capabilities: ["Consent source", "Opt-out", "Suppression", "Change evidence"],
      backendDependency: "PII-free consent lookup and explicit-confirmation atomic opt-out endpoints are wired to the live screen; external IYS delivery results are an async dependency.",
    },
    {
      eyebrow: "Uyum",
      description: "İzin, RET ve suppression durumlarını kaynak deliliyle izler.",
      resourceName: "izin kaydı",
      capabilities: ["İzin kaynağı", "RET", "Suppression", "Değişiklik delili"],
      backendDependency: "PII-siz consent lookup ve açık onaylı atomik RET uçları canlı ekrana bağlıdır; dış İYS teslim sonucu async bağımlılıktır.",
    },
    { eventChannels: ["consentsChanged"] },
  ),
  inbound: collection(
    ["messages.inbound.read"],
    {
      eyebrow: "Message monitoring",
      description: "Monitors inbound MO messages with masked sender and processing status.",
      resourceName: "inbound message",
      capabilities: ["MO", "Keyword", "Webhook delivery", "Suppression impact"],
      backendDependency: "GET /v1/inbound PII-free projection and HMAC cursor endpoint is wired to the live workspace.",
    },
    {
      eyebrow: "Mesaj izleme",
      description: "MO mesajlarını maskeli gönderici ve işlenme durumuyla izler.",
      resourceName: "gelen mesaj",
      capabilities: ["MO", "Keyword", "Webhook teslimi", "Suppression etkisi"],
      backendDependency: "GET /v1/inbound PII-siz projection ve HMAC cursor endpoint'i canlı çalışma alanına bağlıdır.",
    },
    { eventChannels: ["inboundReceived", "webhooksPending"] },
  ),
  otp: workflow(
    ["otp.read", "otp.manage"],
    {
      eyebrow: "OTP",
      description: "Manages OTP policy, TTL, and rate limits without ever displaying code values.",
      resourceName: "OTP policy",
      capabilities: ["TTL", "Attempt and rate limits", "Store readiness", "Delivery summary"],
      backendDependency: "OTP config/metrics and separate POST /v1/otp/send and /verify OpenAPI endpoints are live; the flow fails closed with 503 if no DB store adapter is configured.",
    },
    {
      eyebrow: "OTP",
      description: "OTP politikasını, TTL'i ve hız limitlerini yönetir; kod değeri göstermez.",
      resourceName: "OTP politikası",
      capabilities: ["TTL", "Deneme ve hız limiti", "Store hazır olma", "Teslimat özeti"],
      backendDependency: "OTP config/metrics ile ayrı POST /v1/otp/send ve /verify OpenAPI endpoint'leri canlıdır; DB store adapter'ı yoksa akış 503 fail-closed kalır.",
    },
    { eventChannels: ["messagesPriorityOtp", "deliveriesReceived"] },
  ),
  wallet: workflow(
    ["finance.wallet.read"],
    {
      eyebrow: "Finance",
      description: "Displays available, reserved, and pending balances with currency.",
      resourceName: "wallet",
      capabilities: ["Available balance", "Held amount", "Active pricing", "Approved package"],
      backendDependency: "Wallet, pricing, tax-rules, and packages OpenAPI endpoints are wired to the live permission-aware screen with partial-result support.",
    },
    {
      eyebrow: "Finans",
      description: "Kullanılabilir, ayrılmış ve bekleyen bakiyeyi para birimiyle gösterir.",
      resourceName: "cüzdan",
      capabilities: ["Kullanılabilir bakiye", "Bloke tutar", "Geçerli fiyat", "Onaylı paket"],
      backendDependency: "Wallet, pricing, tax-rules ve packages OpenAPI uçları canlı, permission-bazlı ve kısmi-sonuç destekli ekrana bağlıdır.",
    },
  ),
  ledger: collection(
    ["finance.ledger.read"],
    {
      eyebrow: "Finance",
      description: "Lists append-only ledger entries with references and reconciliation status.",
      resourceName: "ledger entry",
      capabilities: ["Debit/credit", "Reserve", "Reference", "Reconciliation"],
      backendDependency: "Ledger OpenAPI query endpoint is wired to the bounded-date, event-allowlist, and cursor screen; export lives in the reporting module.",
    },
    {
      eyebrow: "Finans",
      description: "Append-only hesap hareketlerini referans ve mutabakat durumuyla listeler.",
      resourceName: "hesap hareketi",
      capabilities: ["Borç/alacak", "Rezerv", "Referans", "Mutabakat"],
      backendDependency: "Ledger OpenAPI query ucu bounded tarih, event allowlist ve cursor ekranına bağlıdır; export raporlama modülündedir.",
    },
  ),
  payments: collection(
    ["finance.payments.read"],
    {
      eyebrow: "Finance",
      description: "Tracks payment attempts with canonical status and provider references.",
      resourceName: "payment",
      capabilities: ["Payment initiation", "3DS status", "Refund", "Reconciliation"],
      backendDependency: "Payment list, detail, and create OpenAPI endpoints are wired to the live screen with non-echoing token handling, 3DS, and reconciliation states.",
    },
    {
      eyebrow: "Finans",
      description: "Ödeme girişimlerini canonical durum ve sağlayıcı referansıyla izler.",
      resourceName: "ödeme",
      capabilities: ["Ödeme başlatma", "3DS durumu", "İade", "Mutabakat"],
      backendDependency: "Payment list/detail/create OpenAPI uçları tokenı tekrar göstermeyen 3DS ve reconciliation durumlarıyla canlı ekrana bağlıdır.",
    },
  ),
  invoices: collection(
    ["finance.invoices.read"],
    {
      eyebrow: "Finance",
      description: "Lists invoices by billing period, status, and downloadable evidence link.",
      resourceName: "invoice",
      capabilities: ["Period", "Tax", "PDF", "Void/credit note"],
      backendDependency: "Invoice list and detail OpenAPI endpoints are wired to the immutable line-item and evidence metadata screen; document signing is a separate permission.",
    },
    {
      eyebrow: "Finans",
      description: "Faturaları dönem, durum ve indirilebilir delil bağlantısıyla listeler.",
      resourceName: "fatura",
      capabilities: ["Dönem", "Vergi", "PDF", "İptal/iade"],
      backendDependency: "Invoice list/detail OpenAPI uçları immutable satır ve delil metadata ekranına bağlıdır; belge imzalama ayrı yetkidir.",
    },
  ),
  "delivery-reports": collection(
    ["reports.read"],
    {
      eyebrow: "Reporting",
      description: "Filters delivery metrics by time range, sender ID, and canonical outcome.",
      resourceName: "delivery report row",
      capabilities: ["Delivery rate", "Latency", "Canonical error", "Async export"],
      backendDependency: "Financial report and async export OpenAPI endpoints are backed by live PostgreSQL data in the delivery/latency view.",
    },
    {
      eyebrow: "Raporlama",
      description: "Teslimat metriklerini zaman, başlık ve canonical sonuçla filtreler.",
      resourceName: "teslimat raporu satırı",
      capabilities: ["Teslim oranı", "Gecikme", "Canonical hata", "Async export"],
      backendDependency: "Financial report ve async export OpenAPI uçları delivery/latency görünümünde gerçek PostgreSQL verisine bağlıdır.",
    },
  ),
  "cost-reports": collection(
    ["reports.read"],
    {
      eyebrow: "Reporting",
      description: "Reports message and segment costs by currency and pricing version.",
      resourceName: "cost report row",
      capabilities: ["Estimated/actual cost", "Pricing version", "Campaign", "Async export"],
      backendDependency: "Financial report and async export OpenAPI endpoints are backed by live PostgreSQL data in the cost view.",
    },
    {
      eyebrow: "Raporlama",
      description: "Mesaj ve segment maliyetlerini para birimi ve fiyat sürümüyle raporlar.",
      resourceName: "maliyet raporu satırı",
      capabilities: ["Tahmini/gerçek maliyet", "Fiyat sürümü", "Kampanya", "Async export"],
      backendDependency: "Financial report ve async export OpenAPI uçları cost görünümünde gerçek PostgreSQL verisine bağlıdır.",
    },
  ),
  "compliance-reports": collection(
    ["reports.read"],
    {
      eyebrow: "Reporting",
      description: "Reports consent, opt-out, content, and sender eligibility with evidence references.",
      resourceName: "compliance report row",
      capabilities: ["Policy version", "Decision", "Evidence", "Async export"],
      backendDependency: "Financial report and async export OpenAPI endpoints are backed by live PostgreSQL data in the compliance view.",
    },
    {
      eyebrow: "Raporlama",
      description: "İzin, RET, içerik ve gönderici uygunluğunu delil referansıyla raporlar.",
      resourceName: "uyum raporu satırı",
      capabilities: ["Politika sürümü", "Karar", "Delil", "Async export"],
      backendDependency: "Financial report ve async export OpenAPI uçları compliance görünümünde gerçek PostgreSQL verisine bağlıdır.",
    },
  ),
  "audit-evidence": collection(
    ["audit.evidence.read"],
    {
      eyebrow: "Compliance",
      description: "Searches tenant audit events through an append-only hash evidence chain.",
      resourceName: "audit evidence",
      capabilities: ["Actor", "Action", "Request ID", "Evidence hash"],
      backendDependency: "GET /v1/audit/evidence PII-free hash-chain projection and HMAC cursor endpoint is wired to the live workspace.",
    },
    {
      eyebrow: "Uyum",
      description: "Tenant denetim olaylarını append-only delil zinciriyle arar.",
      resourceName: "denetim delili",
      capabilities: ["Actor", "İşlem", "Request ID", "Delil hash'i"],
      backendDependency: "GET /v1/audit/evidence PII-siz hash-chain projection ve HMAC cursor endpoint'i canlı çalışma alanına bağlıdır.",
    },
    { eventChannels: ["auditEvents"] },
  ),
  "api-keys": collection(
    ["iam.api_key.read"],
    {
      eyebrow: "Developer center",
      description: "Manages API keys with scopes, expiration, and rotation status.",
      resourceName: "API key",
      capabilities: ["Reveal-once secret", "Scope", "Expiration", "Rotation"],
      backendDependency: "API key metadata, create, and revoke endpoints are wired to the live workspace; the secret is revealed only once.",
    },
    {
      eyebrow: "Geliştirici merkezi",
      description: "API anahtarlarını kapsam, son kullanım ve rotasyon durumuyla yönetir.",
      resourceName: "API anahtarı",
      capabilities: ["Reveal-once secret", "Scope", "Son kullanım", "Rotasyon"],
      backendDependency: "API key metadata/create/revoke endpoint uçları canlı çalışma alanına bağlıdır; secret yalnız bir kez gösterilir.",
    },
    { mode: "security" },
  ),
  webhooks: collection(
    ["messaging.webhook.read"],
    {
      eyebrow: "Developer center",
      description: "Monitors webhook endpoints, signing key rotation, and delivery status.",
      resourceName: "webhook",
      capabilities: ["HTTPS target", "Signing version", "Delivery log", "Replay"],
      backendDependency: "Webhook metadata, delivery, and step-up disable endpoints are live; create/rotate remain closed until the secret-store port lands.",
    },
    {
      eyebrow: "Geliştirici merkezi",
      description: "Webhook hedeflerini, imza anahtarı rotasyonunu ve teslimat durumunu izler.",
      resourceName: "webhook",
      capabilities: ["HTTPS hedef", "İmza sürümü", "Teslimat logu", "Replay"],
      backendDependency: "Webhook metadata/delivery ve step-up disable endpoint uçları canlıdır; create/rotate secret-store portu gelene kadar kapalıdır.",
    },
    { eventChannels: ["webhooksPending"] },
  ),
  sandbox: workflow(
    ["message.send"],
    {
      eyebrow: "Developer center",
      description: "Tests the message preview contract without dispatching to a live carrier.",
      resourceName: "sandbox request",
      capabilities: ["Request example", "Canonical error", "Rate limit", "PII-safe result"],
      backendDependency: "The message preview endpoint is contract-backed; the interactive form shares the same client as Quick Send.",
    },
    {
      eyebrow: "Geliştirici merkezi",
      description: "Gerçek sağlayıcıya çıkmadan mesaj önizleme sözleşmesini sınar.",
      resourceName: "sandbox isteği",
      capabilities: ["Request örneği", "Canonical hata", "Rate limit", "PII-safe sonuç"],
      backendDependency: "Mesaj preview endpoint'i sözleşmede var; interaktif form Hızlı Gönderim ekranında ortak istemciyi kullanır.",
    },
    { mode: "documentation" },
  ),
  "developer-docs": workflow(
    ["tenant.read"],
    {
      eyebrow: "Developer center",
      description: "Documents REST quickstart, error model, idempotency, and event channels in one place.",
      resourceName: "API documentation",
      capabilities: ["OpenAPI 3.1", "AsyncAPI", "Idempotency", "Cursor", "Delivery log"],
      backendDependency: "OpenAPI, AsyncAPI, and webhook schema contract files are published read-only inside the web deployment artifact.",
    },
    {
      eyebrow: "Geliştirici merkezi",
      description: "REST quickstart, hata modeli, idempotency ve olay kanallarını tek yerde açıklar.",
      resourceName: "API dokümanı",
      capabilities: ["OpenAPI 3.1", "AsyncAPI", "Idempotency", "Cursor", "Delivery log"],
      backendDependency: "OpenAPI, AsyncAPI ve webhook schema sözleşme dosyaları web deployment artifact'i içinde salt-okunur yayınlanır.",
    },
    { mode: "documentation", eventChannels: ["deliveriesReceived", "webhooksPending"] },
  ),
  smpp: workflow(
    ["iam.service_account.read"],
    {
      eyebrow: "Developer center",
      description: "Manages tenant SMPP bind, submit_sm, enquire_link, and deliver_sm DLR/MO settings.",
      resourceName: "SMPP access",
      capabilities: ["system_id", "IP allowlist", "TPS/window", "Credential rotation", "DLR/MO"],
      backendDependency: "Tenant SMPP metadata, create, and password-rotate endpoints are live; plaintext credentials are shown only in create/rotate responses.",
    },
    {
      eyebrow: "Geliştirici merkezi",
      description: "Tenant SMPP bind, submit_sm, enquire_link ve deliver_sm DLR/MO ayarlarını yönetir.",
      resourceName: "SMPP erişimi",
      capabilities: ["system_id", "IP allowlist", "TPS/window", "Credential rotasyonu", "DLR/MO"],
      backendDependency: "Tenant SMPP metadata/create/password-rotate endpoint uçları canlıdır ve plaintext yalnız create/rotate yanıtında gösterilir.",
    },
    { mode: "security" },
  ),
  "company-settings": workflow(
    ["settings.company.read"],
    {
      eyebrow: "Settings",
      description: "Manages company profile and contractual identity with strict server-side verification.",
      resourceName: "company setting",
      capabilities: ["Verified identity", "Timezone", "Quiet hours", "Language/transliteration"],
      backendDependency: "GET/PATCH /v1/settings/company endpoints are live; only bounded messaging defaults are mutable while legal identity remains read-only.",
    },
    {
      eyebrow: "Ayarlar",
      description: "Firma profilini ve sözleşmesel kimliği salt server doğrulamasıyla yönetir.",
      resourceName: "firma ayarı",
      capabilities: ["Doğrulanmış kimlik", "Zaman dilimi", "Sessiz saat", "Dil/transliterasyon"],
      backendDependency: "GET/PATCH /v1/settings/company endpoint'leri canlıdır; yalnız bounded mesajlaşma varsayılanları mutasyona açıktır, yasal kimlik salt-okunurdur.",
    },
  ),
  "team-settings": collection(
    ["settings.team.read"],
    {
      eyebrow: "Settings",
      description: "Displays memberships and roles under the principle of least privilege.",
      resourceName: "team member",
      capabilities: ["Membership ID", "Role", "Validity", "Status"],
      backendDependency: "GET /v1/settings/team cursor endpoint is live and read-only; no UI mutations are exposed without a safe mutation contract.",
    },
    {
      eyebrow: "Ayarlar",
      description: "Üyelikleri ve rollerini en az yetki ilkesiyle yönetir.",
      resourceName: "ekip üyesi",
      capabilities: ["Üyelik kimliği", "Rol", "Geçerlilik", "Durum"],
      backendDependency: "GET /v1/settings/team cursor endpoint'i canlı ve salt-okunurdur; güvenli mutation sözleşmesi olmadığı için UI işlem üretmez.",
    },
    { supportsExport: false },
  ),
  "security-settings": workflow(
    ["settings.security.read"],
    {
      eyebrow: "Settings",
      description: "Shows effective MFA, session, IP, and re-authentication policies.",
      resourceName: "security policy",
      capabilities: ["MFA/AAL2", "BFF cookie", "Exact-origin CSRF", "E-sign/OTP fail-closed"],
      backendDependency: "GET /v1/settings/security endpoint surfaces the server's active immutable security policy live.",
    },
    {
      eyebrow: "Ayarlar",
      description: "MFA, oturum, IP ve yeniden doğrulama politikasını gösterir.",
      resourceName: "güvenlik politikası",
      capabilities: ["MFA/AAL2", "BFF cookie", "Exact-origin CSRF", "E-imza/OTP fail-closed"],
      backendDependency: "GET /v1/settings/security endpoint'i sunucunun etkin ve immutable güvenlik politikasını canlı gösterir.",
    },
    { mode: "security" },
  ),
  "integration-settings": collection(
    ["settings.integrations.read"],
    {
      eyebrow: "Settings",
      description: "Monitors tenant integrations without exposing secret values.",
      resourceName: "integration",
      capabilities: ["Connection status", "Scope", "Last verified", "Secret-free metadata"],
      backendDependency: "GET /v1/settings/integrations endpoint provides a live secret-free projection; credential mutations are not offered on this surface.",
    },
    {
      eyebrow: "Ayarlar",
      description: "Tenant entegrasyonlarını secret değer göstermeden izler.",
      resourceName: "entegrasyon",
      capabilities: ["Bağlantı durumu", "Scope", "Son doğrulama", "Secret-siz metadata"],
      backendDependency: "GET /v1/settings/integrations endpoint'i canlı secret-free projection'dır; credential mutasyonu bu yüzeyde yoktur.",
    },
    { supportsExport: false },
  ),
  "ops-overview": workflow(
    ["platform.overview.read"],
    {
      eyebrow: "Platform operations",
      description: "Summarizes deployment status, tenant readiness, and durable job records without exposing PII.",
      resourceName: "operations overview",
      capabilities: [
        "Deployment status", "Tenant and pending tenant counts",
        "Unpublished outbox", "Unreplayed dead-letter", "incident.opened count",
      ],
      backendDependency: "GET /v1/admin/ops/overview provides a live PII-free read model of deployment, tenant, unpublished transactional outbox, unreplayed dead-letter, and incident.opened counters.",
    },
    {
      eyebrow: "Platform operasyonu",
      description: "Deployment durumunu, tenant hazırlığını ve kalıcı iş kayıtlarını PII göstermeden özetler.",
      resourceName: "operasyon özeti",
      capabilities: [
        "Deployment durumu", "Tenant ve pending tenant sayısı",
        "Yayınlanmamış outbox", "Replay edilmemiş dead-letter", "incident.opened kayıt sayısı",
      ],
      backendDependency: "GET /v1/admin/ops/overview deployment, tenant, yayınlanmamış transactional outbox, replay edilmemiş dead-letter ve incident.opened sayaçlarını PII içermeyen canlı read-model olarak sunar.",
    },
    { mode: "operations" },
  ),
  "ops-tenants": collection(
    ["platform.tenants.read"],
    {
      eyebrow: "Platform operations",
      description: "Searches tenants by status, risk class, and site scope without exposing PII.",
      resourceName: "tenant",
      capabilities: ["Status", "Risk class", "Site", "Onboarding"],
      backendDependency: "GET /v1/admin/ops/tenants is live with a bounded cursor and optional tenant filter; no export contract exists.",
    },
    {
      eyebrow: "Platform operasyonu",
      description: "Tenant'ları durum, risk ve site kapsamıyla arar; PII göstermez.",
      resourceName: "tenant",
      capabilities: ["Durum", "Risk sınıfı", "Site", "Onboarding"],
      backendDependency: "GET /v1/admin/ops/tenants bounded cursor ve isteğe bağlı tenant filtresiyle canlıdır; export sözleşmesi yoktur.",
    },
  ),
  "ops-tenant-detail": workflow(
    ["platform.tenants.read"],
    {
      eyebrow: "Platform operations",
      description: "Displays tenant status and time-bound impersonation prerequisites.",
      resourceName: "tenant detail",
      capabilities: ["Risk", "Usage", "Suspension", "Time-bound impersonation"],
      backendDependency: "GET /v1/admin/ops/tenants/{tenant_id} is live; impersonation cannot be initiated because no mutation contract exists.",
    },
    {
      eyebrow: "Platform operasyonu",
      description: "Tenant durumunu ve süreli impersonation önkoşullarını gösterir.",
      resourceName: "tenant ayrıntısı",
      capabilities: ["Risk", "Kullanım", "Askıya alma", "Süreli impersonation"],
      backendDependency: "GET /v1/admin/ops/tenants/{tenant_id} canlıdır; impersonation mutation sözleşmesi bulunmadığı için başlatılamaz.",
    },
    { mode: "security" },
  ),
  "ops-onboarding": collection(
    ["platform.onboarding.review"],
    {
      eyebrow: "Platform compliance",
      description: "Reviews company onboarding applications with decision rationale and policy version.",
      resourceName: "onboarding review",
      capabilities: ["Application summary", "Document status", "Risk", "Decision"],
      backendDependency: "Wired to the live onboarding queue and immutable review mutation contract that derives the target tenant server-side.",
    },
    {
      eyebrow: "Platform uyum",
      description: "Firma başvurularını karar gerekçesi ve politika sürümüyle inceler.",
      resourceName: "onboarding incelemesi",
      capabilities: ["Başvuru özeti", "Belge durumu", "Risk", "Karar"],
      backendDependency: "Canlı onboarding kuyruğu ve hedef tenant'ı kayıttan türeten immutable review mutation sözleşmesine bağlıdır.",
    },
    { supportsExport: false, adminReview: "application" },
  ),
  "ops-header-reviews": collection(
    ["platform.compliance.review"],
    {
      eyebrow: "Platform compliance",
      description: "Reviews sender IDs with supporting evidence and documented decisions.",
      resourceName: "sender ID review",
      capabilities: ["Sender ID", "Document", "Risk", "Decision"],
      backendDependency: "Wired to the live sender ID queue and immutable review mutation contract that rejects client-supplied tenant headers.",
    },
    {
      eyebrow: "Platform uyum",
      description: "Gönderici başlıklarını delil ve gerekçeli kararla inceler.",
      resourceName: "başlık incelemesi",
      capabilities: ["Başlık", "Belge", "Risk", "Karar"],
      backendDependency: "Canlı başlık kuyruğu ve tenant-header kabul etmeyen immutable review mutation sözleşmesine bağlıdır.",
    },
    { supportsExport: false, adminReview: "header" },
  ),
  "ops-content-reviews": collection(
    ["platform.compliance.review"],
    {
      eyebrow: "Platform compliance",
      description: "Concludes domain and compliance reviews with an explicit policy version.",
      resourceName: "content review",
      capabilities: ["Target", "Evidence", "Policy", "Decision"],
      backendDependency: "Wired to the live domain queue and immutable review mutation contract that rejects client-supplied tenant headers.",
    },
    {
      eyebrow: "Platform uyum",
      description: "Domain/uyum incelemelerini politika sürümüyle sonuçlandırır.",
      resourceName: "içerik incelemesi",
      capabilities: ["Hedef", "Delil", "Politika", "Karar"],
      backendDependency: "Canlı domain kuyruğu ve tenant-header kabul etmeyen immutable review mutation sözleşmesine bağlıdır.",
    },
    { supportsExport: false, adminReview: "domain" },
  ),
  "ops-iys": collection(
    ["platform.iys.read"],
    {
      eyebrow: "Platform compliance",
      description: "Monitors IYS synchronization and discrepancy records.",
      resourceName: "IYS job",
      capabilities: ["Synchronization", "Discrepancy", "Retry", "Evidence"],
      backendDependency: "IYS sync metadata is served live via a PII-free bounded platform read-model endpoint.",
    },
    {
      eyebrow: "Platform uyum",
      description: "İYS senkronizasyon ve uyuşmazlık kayıtlarını izler.",
      resourceName: "İYS işi",
      capabilities: ["Senkronizasyon", "Uyuşmazlık", "Retry", "Delil"],
      backendDependency: "İYS sync metadata'sı PII içermeyen bounded platform read-model endpoint'i üzerinden canlıdır.",
    },
  ),
  "ops-kep": collection(
    ["platform.kep.read"],
    {
      eyebrow: "Platform compliance",
      description: "Monitors KEP submissions and delivery evidence records.",
      resourceName: "KEP job",
      capabilities: ["Submission", "Delivery", "Evidence", "Retry"],
      backendDependency: "Evidence IDs and hash metadata are served live via a read-model endpoint without exposing KEP content bodies.",
    },
    {
      eyebrow: "Platform uyum",
      description: "KEP başvurularını ve teslim delillerini izler.",
      resourceName: "KEP işi",
      capabilities: ["Başvuru", "Teslim", "Delil", "Retry"],
      backendDependency: "KEP içerik gövdesi olmadan delil kimliği ve hash metadata'sı canlı read-model endpoint'i üzerinden gösterilir.",
    },
  ),
  "ops-esign": collection(
    ["platform.esign.read"],
    {
      eyebrow: "Platform compliance",
      description: "Monitors e-signature challenges and verification results without exposing secrets.",
      resourceName: "e-sign operation",
      capabilities: ["Challenge", "Verification", "Duration", "Error class"],
      backendDependency: "Verification metadata is served live via a read-model endpoint without exposing certificates or secret material.",
    },
    {
      eyebrow: "Platform uyum",
      description: "E-imza challenge ve doğrulama sonuçlarını secret içermeden izler.",
      resourceName: "e-imza işlemi",
      capabilities: ["Challenge", "Doğrulama", "Süre", "Hata sınıfı"],
      backendDependency: "E-imza sertifika/secret materyali olmadan doğrulama metadata'sı canlı read-model endpoint'i üzerinden gösterilir.",
    },
  ),
  "ops-providers": collection(
    ["platform.providers.read"],
    {
      eyebrow: "Message operations",
      description: "Monitors provider connections with health, capacity, and circuit status.",
      resourceName: "provider",
      capabilities: ["Health", "TPS", "Circuit", "Drain"],
      backendDependency: "Provider submit health is derived from live submit-attempt records; no drain mutation contract exists.",
    },
    {
      eyebrow: "Mesaj operasyonu",
      description: "Provider bağlantılarını health, kapasite ve circuit durumu ile yönetir.",
      resourceName: "provider",
      capabilities: ["Health", "TPS", "Circuit", "Drain"],
      backendDependency: "Provider submit sağlığı gerçek submit-attempt kayıtlarından okunur; drain mutation sözleşmesi yoktur.",
    },
  ),
  "ops-routes": collection(
    ["platform.routes.read"],
    {
      eyebrow: "Message operations",
      description: "Reviews route priority, suffix, and canary gates scoped by site.",
      resourceName: "message route",
      capabilities: ["Priority", "Provider", "Canary", "Route kill switch"],
      backendDependency: "Route assignments are derived from live submit-attempt records; no route mutation contract exists.",
    },
    {
      eyebrow: "Mesaj operasyonu",
      description: "Route öncelik, suffix ve canary kapılarını site kapsamında yönetir.",
      resourceName: "mesaj rotası",
      capabilities: ["Öncelik", "Provider", "Canary", "Route kill switch"],
      backendDependency: "Route atamaları gerçek submit-attempt kayıtlarından okunur; route mutation sözleşmesi yoktur.",
    },
  ),
  "ops-traffic": collection(
    ["platform.traffic.read"],
    {
      eyebrow: "Message operations",
      description: "Monitors traffic by tenant, route, provider, and canonical outcome.",
      resourceName: "traffic metric",
      capabilities: ["TPS", "Latency", "Error rate", "Canary"],
      backendDependency: "PII-free canonical message traffic projection is live with a bounded cursor; no export contract exists.",
    },
    {
      eyebrow: "Mesaj operasyonu",
      description: "Trafiği tenant, route, provider ve canonical sonuçla izler.",
      resourceName: "trafik metriği",
      capabilities: ["TPS", "Latency", "Hata oranı", "Canary"],
      backendDependency: "PII içermeyen canonical mesaj trafik izdüşümü bounded cursor ile canlıdır; export sözleşmesi yoktur.",
    },
  ),
  "ops-queues": collection(
    ["platform.queues.read"],
    {
      eyebrow: "Message operations",
      description: "Monitors queue depth, lag, lease, and consumer health.",
      resourceName: "queue",
      capabilities: ["Depth", "Oldest age", "Lease", "Consumer"],
      backendDependency: "Transactional outbox metadata is live; no consumer pause mutation contract exists.",
    },
    {
      eyebrow: "Mesaj operasyonu",
      description: "Kuyruk derinliği, gecikme, lease ve tüketici sağlığını izler.",
      resourceName: "kuyruk",
      capabilities: ["Depth", "Oldest age", "Lease", "Consumer"],
      backendDependency: "Transactional outbox metadata'sı canlıdır; consumer pause mutation sözleşmesi yoktur.",
    },
  ),
  "ops-dlq": collection(
    ["platform.dlq.read"],
    {
      eyebrow: "Message operations",
      description: "Inspects dead-letter and unknown DLR records by canonical class and plans controlled replay.",
      resourceName: "DLQ/unknown DLR record",
      capabilities: ["Unknown DLR", "Canonical error", "Payload hash", "Replay"],
      backendDependency: "Payload-free dead-letter metadata is live; no replay mutation contract exists.",
    },
    {
      eyebrow: "Mesaj operasyonu",
      description: "DLQ ve unknown DLR kayıtlarını canonical sınıfla inceler ve kontrollü replay planlar.",
      resourceName: "DLQ/unknown DLR kaydı",
      capabilities: ["Unknown DLR", "Canonical hata", "Payload hash", "Replay"],
      backendDependency: "Payload içermeyen dead-letter metadata'sı canlıdır; replay mutation sözleşmesi yoktur.",
    },
  ),
  "ops-pricing": collection(
    ["finance.pricing.read"],
    {
      eyebrow: "Platform finance",
      description: "Manages pricing versions by effective window and currency.",
      resourceName: "pricing version",
      capabilities: ["Effective window", "Route", "Segment", "Four-eyes publish"],
      backendDependency: "Admin pricing OpenAPI read/create endpoints are live with server-side step-up, permission, reason, distinct-approver, and evidence checks.",
    },
    {
      eyebrow: "Platform finans",
      description: "Fiyat sürümlerini geçerlilik aralığı ve para birimiyle yönetir.",
      resourceName: "fiyat sürümü",
      capabilities: ["Geçerlilik", "Route", "Segment", "Dört göz yayın"],
      backendDependency: "Admin pricing OpenAPI read/create uçları server-side step-up, permission, reason, farklı approver ve evidence kontrolüyle canlıdır.",
    },
  ),
  "ops-taxes": collection(
    ["finance.taxes.read"],
    {
      eyebrow: "Platform finance",
      description: "Manages tax rules by country, rate, and effective period.",
      resourceName: "tax rule",
      capabilities: ["Country", "Rate", "Effective window", "Version"],
      backendDependency: "Admin tax-rules OpenAPI read/create endpoints are live with server-side step-up, distinct-approver, and external decision evidence checks.",
    },
    {
      eyebrow: "Platform finans",
      description: "Vergi kurallarını ülke, oran ve geçerlilik dönemiyle yönetir.",
      resourceName: "vergi kuralı",
      capabilities: ["Ülke", "Oran", "Geçerlilik", "Sürüm"],
      backendDependency: "Admin tax-rules OpenAPI read/create uçları server-side step-up, farklı approver ve dış karar deliliyle canlıdır.",
    },
  ),
  "ops-payments": collection(
    ["finance.payments.read"],
    {
      eyebrow: "Platform finance",
      description: "Tracks payment attempts by provider, canonical status, and reconciliation.",
      resourceName: "payment transaction",
      capabilities: ["Provider", "Canonical status", "Refund", "Reconciliation"],
      backendDependency: "Admin payments OpenAPI list endpoint is live with token-free canonical status and reconciliation fields.",
    },
    {
      eyebrow: "Platform finans",
      description: "Ödeme denemelerini sağlayıcı, canonical durum ve mutabakatla izler.",
      resourceName: "ödeme işlemi",
      capabilities: ["Provider", "Canonical durum", "İade", "Mutabakat"],
      backendDependency: "Admin payments OpenAPI list ucu token içermeyen canonical durum ve reconciliation alanıyla canlıdır.",
    },
  ),
  "ops-invoices": collection(
    ["finance.invoices.read"],
    {
      eyebrow: "Platform finance",
      description: "Monitors invoice generation, signing, and delivery status.",
      resourceName: "invoice job",
      capabilities: ["Period", "Generation", "Signing", "Delivery"],
      backendDependency: "Admin invoices OpenAPI list endpoint is wired to the selected tenant's invoice metadata and canonical status.",
    },
    {
      eyebrow: "Platform finans",
      description: "Fatura üretim, imzalama ve teslim durumunu izler.",
      resourceName: "fatura işi",
      capabilities: ["Dönem", "Üretim", "İmza", "Teslim"],
      backendDependency: "Admin invoices OpenAPI list ucu seçili tenant'ın fatura metadata ve canonical durumuna bağlıdır.",
    },
  ),
  "ops-settlements": collection(
    ["finance.reconciliation.read"],
    {
      eyebrow: "Platform finance",
      description: "Tracks provider and payment settlement discrepancies with evidence.",
      resourceName: "settlement",
      capabilities: ["Period", "Expected", "Actual", "Discrepancy"],
      backendDependency: "Settlement OpenAPI list, detail, open, and decision endpoints are live with verified-object, step-up, and distinct-reviewer checks.",
    },
    {
      eyebrow: "Platform finans",
      description: "Provider ve ödeme mutabakat farklarını delille izler.",
      resourceName: "mutabakat",
      capabilities: ["Dönem", "Beklenen", "Gerçek", "Fark"],
      backendDependency: "Settlement OpenAPI list/detail/open/decision uçları verified object, step-up ve farklı reviewer kontrolleriyle canlıdır.",
    },
  ),
  "ops-audit": collection(
    ["platform.audit.read"],
    {
      eyebrow: "Platform security",
      description: "Searches platform audit events by actor, tenant, request ID, and hash chain.",
      resourceName: "platform audit event",
      capabilities: ["Actor", "Tenant", "Request ID", "Hash chain"],
      backendDependency: "Immutable audit metadata is served live via a bounded read-model endpoint without PII or raw metadata; export is not available.",
    },
    {
      eyebrow: "Platform güvenliği",
      description: "Platform audit olaylarını actor, tenant, request ve hash ile arar.",
      resourceName: "platform audit olayı",
      capabilities: ["Actor", "Tenant", "Request ID", "Hash zinciri"],
      backendDependency: "Immutable audit metadata'sı PII/raw metadata olmadan bounded read-model endpoint'i üzerinden canlıdır; export yoktur.",
    },
    { eventChannels: ["auditEvents"] },
  ),
  "ops-evidence": collection(
    ["platform.evidence.read"],
    {
      eyebrow: "Platform security",
      description: "Monitors evidence bundles with retention and legal hold status.",
      resourceName: "evidence bundle",
      capabilities: ["Hash", "Retention", "Legal hold", "Signature"],
      backendDependency: "WORM evidence manifest and hash-chain metadata are served live via a bounded read-model endpoint; export is not available.",
    },
    {
      eyebrow: "Platform güvenliği",
      description: "Delil paketlerini retention ve legal hold durumuyla izler.",
      resourceName: "delil paketi",
      capabilities: ["Hash", "Retention", "Legal hold", "İmza"],
      backendDependency: "WORM evidence manifest ve hash zinciri metadata'sı bounded read-model endpoint'i üzerinden canlıdır; export yoktur.",
    },
  ),
  "ops-incidents": collection(
    ["platform.incidents.read"],
    {
      eyebrow: "Platform operations",
      description: "Tracks incidents by impact, commander, timeline, and supporting evidence.",
      resourceName: "incident",
      capabilities: ["Impact", "Commander", "Timeline", "Postmortem"],
      backendDependency: "Incident records are read from immutable incident audit events; no incident mutation contract exists.",
    },
    {
      eyebrow: "Platform operasyonu",
      description: "Olayları etki, komutan, zaman çizelgesi ve delille yönetir.",
      resourceName: "olay",
      capabilities: ["Etki", "Komutan", "Timeline", "Postmortem"],
      backendDependency: "Olay kayıtları immutable incident audit olaylarından okunur; incident mutation sözleşmesi yoktur.",
    },
  ),
  "ops-system": workflow(
    ["platform.system.read"],
    {
      eyebrow: "Platform security",
      description: "Enforces global, site, route, tenant, and canary controls fail-closed.",
      resourceName: "system control",
      capabilities: ["Global kill switch", "Site fence", "Route gate", "Canary", "Feature flag"],
      backendDependency: "Deployment identity and config-owned runtime control state are surfaced read-only; no synthetic kill-switch mutation exists.",
    },
    {
      eyebrow: "Platform güvenliği",
      description: "Global/site/route/tenant/canary kapılarını fail-closed yönetir.",
      resourceName: "sistem kapısı",
      capabilities: ["Global kill switch", "Site fence", "Route kapısı", "Canary", "Feature flag"],
      backendDependency: "Deployment kimliği ve config-owned runtime control gerçeği salt okunur sunulur; fake kill-switch mutation yoktur.",
    },
    { mode: "security" },
  ),
} as const satisfies Record<OperationalRouteId, BilingualModuleSpec>;

type OperationalModuleCatalog = Readonly<Record<OperationalRouteId, ModuleDefinition>>;

function buildCatalog(locale: SupportedLocale): OperationalModuleCatalog {
  const catalog = {} as Record<OperationalRouteId, ModuleDefinition>;
  for (const routeId of Object.keys(bilingualModules) as OperationalRouteId[]) {
    catalog[routeId] = materializeModule(bilingualModules[routeId], locale);
  }
  return catalog;
}

const operationalModulesEn: OperationalModuleCatalog = buildCatalog("en");
const operationalModulesTr: OperationalModuleCatalog = buildCatalog("tr");

export const operationalModules: OperationalModuleCatalog = operationalModulesEn;

export function getLocalizedModule(
  routeId: OperationalRouteId,
  locale: SupportedLocale,
): ModuleDefinition {
  return locale === "tr" ? operationalModulesTr[routeId] : operationalModulesEn[routeId];
}

export function getOperationalModule(
  routeId: OperationalRouteId,
  locale?: SupportedLocale,
): ModuleDefinition {
  const active = locale ?? getActiveLocale();
  return getLocalizedModule(routeId, active);
}
