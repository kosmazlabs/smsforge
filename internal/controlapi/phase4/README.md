# Faz 4 kontrol düzlemi

Bu paket template, segment, campaign ve tokenized consent işlemlerinin tenant HTTP
sınırıdır. `cmd/control-api`, `internal/controlapi/runtime.Builder` üzerinden Faz 2
ve Faz 4 handler'larını aynı doğrulanmış BFF/bearer/API-key middleware ağacına
bağlar. `X-Tenant-ID` yalnız yetkilendirme seçicisidir; repository scope'u güncel
membership/API-key sonucundaki tenant ve actor ile kurulur.

## Kalıcı ve uygulanmış yüzey

- Template create/list/detail, immutable version, submit-review ve dört-göz
  approve/reject.
- Segment create/list/detail, bounded immutable rule version ve gerçek relational
  estimate. HMAC cursor tenant ve kaynak türüne bağlıdır; sayfa üst sınırı 200'dür.
- Campaign create/list/detail, bounded server-side recipient snapshot finalize ve
  immutable snapshot özeti, submit-review, dört-göz approve/reject, schedule,
  pause/resume/cancel ve normal durable message kabul hattını kullanan test-send.
- PII plaintext döndürmeyen consent lookup ve atomik RET. RET aynı transaction'da
  consent cache, IYS write job, aktif suppression, bekleyen recipient iptali,
  append-only evidence, audit ve canonical outbox kaydı üretir.
- Sender-header/domain başvuru ve durum okumaları ile suppression CRUD, aynı runtime
  içinde mount edilen Faz 2 handler yüzeyinden sunulur.

Mutation'lar PostgreSQL tabanlı durable idempotency store kullanır. Repository'ler
yalnız `platform/postgres.Pool` tenant transaction'ları içinde, fixed-search-path
SECURITY DEFINER RPC'lerini çağırır. Runtime rolünün Faz 4 tablolarına doğrudan
SELECT/INSERT/UPDATE/DELETE yetkisi yoktur.

## Snapshot ve test-send composition

- `POST /v1/campaigns/{id}/snapshot/finalize`, tenant'ı yalnız doğrulanmış
  scope'tan alır. Local/CI finalizer en fazla 1.000 kişilik ciphertext/token
  projectionını açar, bounded segment AST'sini değerlendirir, suppression uygular,
  deterministic varyant seçer, gerçek quote hash/fiyat sürümünü üretir ve yalnız
  yeniden şifrelenmiş gerekli değişkenlerle immutable manifesti tek serializable
  RPC'de yazar. 1.001 kayıt sessizce kesilmez; istek kapanır.
- Local/CI test-send, ayrı `svc_ingest` bağlantısıyla normal message application
  service'ini kullanır; compliance, quote, bakiye, protection, idempotency ve
  durable outbox yollarını atlamaz. Recipient plaintext snapshot tablolarına veya
  HTTP yanıtına girmez.
- Non-local ortamlarda `phase4.SnapshotFinalizer` ve `phase4.TestSender`
  production composition tarafından enjekte edilmelidir. Eksik portlarda ilgili
  endpoint 503 döner ve control-api readiness açılmaz.

## Bilerek fail-closed kalan bağımlılıklar
- Non-local/CI ortamlarında PII KMS/HSM protector, API-key material provider,
  object-store presigner/inspector, step-up authorizer ve cursor key dışarıdan
  sağlanmalıdır. Staging, restore ve iki production rolü sentetik fallback alamaz;
  readiness fail-closed olur. Bugünkü `cmd/control-api` boş `Ports{}` ile başlar,
  dolayısıyla non-local ortam deploy katmanı bu portları enjekte etmeden hazır olmaz.
- Canlı İYS transportu bu dilimde yoktur. RET yalnız durable `iys_write_jobs` ve
  outbox üretir; dış teslim/uzlaşma worker'ı ayrı production bağımlılığıdır.
- Template/segment archive, campaign export ve snapshot recipient export mevcut
  şemada güvenli RPC ile desteklenmediği için endpoint olarak sunulmaz.

HTTP ve veritabanı yanıtlarında message body, recipient/MSISDN, ciphertext, token,
credential veya raw object key bulunmaz. Test-send ve consent recipient girdileri
tokenization öncesi ortak TR mobil E.164 normalizer'ından geçirilir.
