# Müşteri yöneticisi kılavuzu

**Belge durumu:** repo yüzeylerine göre hazırlanmış kullanım rehberi; temiz
kullanıcı kabulü `NOT_RUN`

**Hedef kitle:** tenant owner/admin ile gerektiğinde finance, compliance,
operator/analyst ve developer kullanıcıları

**Yetkili sözleşmeler:** [web rota manifesti](../../apps/web/src/routes/manifest.ts),
[modül kataloğu](../../apps/web/src/features/operations/module-catalog.ts) ve
[public OpenAPI](../../contracts/openapi/public-v1.yaml)

Bu kılavuz yerel/CI ürün yüzeyinin güvenli kullanımını anlatır. Canlı operatör,
İYS, KEP, e-imza, ödeme veya fatura kabulü yerine geçmez. Her ekranda görünen
rol/menü yalnız kullanıcı deneyimidir; son yetki kararı backend'in güncel
üyelik/permission kontrolü ve PostgreSQL RLS politikasıdır.

## 1. Başlamadan önce

Yerel ortamı [yerel kurulum ve doğrulama kılavuzuna](local-install-and-validation.md)
göre başlatın. Web arayüzü sağlıklı `core` profilde
<http://app.sms.localhost:8080> adresindedir. Yerel ortam gerçek gönderimi
kapalı, sentetik verili ve fake entegrasyonludur.

Kimlik bilgisi dosyasının sadece yolunu alın:

```sh
make local-credentials-path
```

Komut secret değer basmaz. Dönen dosya regular file ve mode `0600` olmalıdır.
Dosyayı grup/diğer kullanıcılar için okunur yapmayın; içeriğini ticket, chat,
ekran görüntüsü, terminal geçmişi veya kanıt paketine kopyalamayın. Yerel
kullanıcıların ortak parolası dosyadaki `LOCAL_DEMO_PASSWORD` değeridir.

Yerel Auth fixture'ları aşağıdaki sentetik, teslim edilemez
`example.invalid` adreslerini oluşturur:

| Kullanım | Yerel e-posta | Backend yetki kaynağı |
|---|---|---|
| Tenant sahibi | `owner@tenant-a.sms.example.invalid` | `tenant_owner` üyeliği |
| Tenant yöneticisi | `admin@tenant-a.sms.example.invalid` | `tenant_admin` üyeliği |
| Finans | `finance@tenant-a.sms.example.invalid` | `local_finance` permission seti |
| Uyum | `compliance@tenant-a.sms.example.invalid` | uyum rolü/permission seti |
| Operasyon | `operator@tenant-a.sms.example.invalid` | `tenant_operator` üyeliği |
| Raporlama | `analyst@tenant-a.sms.example.invalid` | `local_analyst` permission seti |
| Geliştirici | `developer@tenant-a.sms.example.invalid` | `local_developer` permission seti |

Bir menünün görünmesi mutasyon yetkisi olduğunu göstermez. `403` durumunda
istemci tarafında rol eklemek veya tenant kimliğini değiştirmek yerine güncel
üyelik ve gereken permission'ı kontrol edin.

## 2. Oturum ve tenant seçimi

Bu bölüm sözleşmedeki hedef akıştır. Mevcut snapshot'ta PostgreSQL auth adapter'ı
BFF session, API key ve aktif membership için 11 exact runtime function
imzasının tamamını ister. Reviewer-blocked 025 migration mevcut migration
dizisinde olmadığı için bunların 10 `_v2` imzası eksiktir. Aynı runtime-surface
kontrolü hem control API hem message API readiness akışında çalıştığı için yalnız
browser exchange değil, tenant/API authorization da fail-closed kalır. Fresh
PostgreSQL 17 migration/RLS koşusunun 45/45 PASS olması bu fonksiyonları yaratmaz.
`make test-e2e` içindeki hermetic BFF testi de eksik database yüzeyinin yerine
geçmez; aşağıdaki adımları başarılı kabul etmeden önce 025 onayı, migration
integrity ve gerçek Compose kanıtı gerekir.

1. `/login` üzerinden sentetik e-posta ve korunan yerel parolayla giriş yapın.
2. Auth access token'ı server tarafından doğrulandıktan sonra browser, opaque
   `__Host-sms_session` BFF cookie'sine geçer. Cookie HttpOnly, Secure ve
   SameSite=Strict'tir; JavaScript veya browser storage içine kopyalanmamalıdır.
3. Mutation istekleri reveal-once, session-bound CSRF değeri ve tam eşleşen
   `Origin` gerektirir. Sayfa yenilemesinde CSRF bellekte yoksa istemci session
   refresh ile cookie'yi atomik döndürür.
4. Tenant seçimi yalnız bir authorization selector'dır. `X-Tenant-ID` sunucuda
   güncel aktif üyelikle eşleşmeden yetki oluşturmaz. Form/body/query içine
   tenant kimliği eklemeyin.
5. MFA gereken işlemde `/auth/mfa` Supabase TOTP challenge/verify akışını ve AAL2
   session exchange'i kullanır. E-imza challenge/verify akışı 022/025 onayı
   olmadan açılmaz; `/auth/esign` yalnız güvenli metadata gösterebilir.
6. İş bitince uygulama içi logout'u kullanın. Cookie veya browser verisini elle
   kopyalamayın.

Password login ve cross-tenant üyelik kontrolü için operatör
[`make smoke-local-identities PROFILE=core`](local-install-and-validation.md#6-çalışan-stack-doğrulaması)
kanıtını üretir. Bu smoke BFF exchange/rotation yapmaz ve tam rol/tarayıcı kabul
matrisi değildir.

## 3. Ana müşteri çalışma alanları

### 3.1 Firma onboarding ve gönderici varlıkları

| İş | Rota | Mevcut davranış |
|---|---|---|
| Firma başvurusu | `/onboarding` | Başvuru oluşturma, belge metadata ekleme, gönderme ve immutable inceleme sonuçlarını okuma |
| Gönderici başlığı | `/headers` | Başlık oluşturma, belge ilişkilendirme, gönderme ve durum izleme |
| Domain | `/settings/domains` | Domain oluşturma, doğrulama bilgisi gönderme ve platform kararını izleme |

Kurallar:

- Yalnız tenant owner/admin onboarding yönetir; başlık/domain menü görünürlüğü
  uyum rollerini de kapsayabilir. Gerçek karar yine permission kontrolündedir.
- Yüklenen dosyanın kendisi yerine tenant-bound object metadata ve tarama
  durumu kullanılır. Bir belgeyi başka tenant'ın object ID'siyle bağlamaya
  çalışmayın.
- “Gönderildi” durumu “onaylandı” değildir. Platform tarafında başvuru,
  başlık ve domain için ayrı immutable review gerekir.
- Yerel FakeKEP/FakeESign ve sentetik onay kayıtları hukuki delil veya gerçek
  operatör başlık kabulü değildir.

### 3.2 Kişiler, listeler ve import

- `/contacts`: tenant içindeki kişi kayıtlarını yönetir. UI ve liste
  projeksiyonlarında tam MSISDN veya açık PII gösterilmemelidir.
- `/lists`: statik liste oluşturur ve üyelik ekleme/çıkarma yapar.
- `/imports`: CSV/XLSX dosyasını object lifecycle üzerinden alır; preview
  maskeli ve en fazla 100 satırdır. Mapping doğrulanmadan `run` başlatmayın.
- `/segments`: bounded relational segment kuralı, sürüm ve estimate sunar.
  Şifreli custom-field predicate'leri için tenant/deployment/field/type-bound
  migration-free blind-index domain ve protocol-v1 golden vektörleri vardır;
  yalnız exact `equality`, `in` ve `exists` tasarlanmıştır. Ancak 055 persistence,
  atomic contact/import write, segment-v2 RPC/RLS/grant ve rotation/backfill
  yüzeyi onaylanıp uygulanmadığından mevcut estimate hâlâ
  `operation_unavailable` ile fail-closed kalır. Prefix/contains/range veya
  client-side decrypt/filter ile bu sınırı aşmayın. Teknik sınır için
  [blind-index handoff'unu](../encrypted-custom-field-segments.md) izleyin.
- Import iptali, kısmi hata ve error page durumlarını ayrı kaydedin. “HTTP 2xx”
  tek başına tüm satırların işlendiğini söylemez.

Import dosyası veya hata çıktısı kanıt paketine konacaksa veri minimizasyonu ve
[sınıflandırma kuralları](../compliance/data-classification.md) uygulanmalıdır.

### 3.3 Şablon ve kampanya

1. `/templates` üzerinde şablonu ve immutable sürümünü oluşturun.
2. Değişken şemasını ve server-side önizlemeyi doğrulayın.
3. Gerekiyorsa sürümü bağımsız incelemeye gönderin; yazar kendi onaylayanı
   olamaz.
4. `/campaigns/new` üzerinde brand, onaylı başlık, şablon sürümü, hedef ve zaman
   penceresini seçin.
5. Recipient snapshot/finalize sonucunu, tahmini segment/maliyet ve compliance
   kararını inceleyin.
6. Review gereken kampanyayı farklı yetkiliye onaylatın; ardından schedule
   edin. Pause/resume/cancel için ekrandaki güncel version'ı kullanın.
7. `/campaigns/:id` üzerinden aggregate ilerlemeyi ve `/messages` üzerinden
   PII-siz mesaj projection'larını izleyin.

Önemli sınırlar:

- Client'ın `message_class` alanı sınıf yetkisi vermez. Genel `/v1/messages`
  yolu server-owned genel iş akışıdır ve mevcut composition'da commercial
  sınıflandırılır. OTP yalnız ayrı `/v1/otp/*` iş akışından, transactional ise
  yalnız doğrulanmış server-owned amaç/şablon delilinden doğmalıdır.
- 054 migration/runtime onayı olmadan milyon-recipient async expansion için
  production job/staging tabloları, dar RPC grant'leri ve primary-only worker
  wiring'i yoktur. Ekranda contract bulunması bu eksikliği tamamlamaz.
- Finite, timezone-aware recurrence ve strict signal/calendar drip için
  migration-free domain slice'ları vardır; bu bir runnable ürün akışı değildir.
  Mevcut şema kampanya başına tek schedule ve tek immutable snapshot tutar;
  scheduler ilk due claim'de schedule'ı `completed` yapıp `next_run_at` değerini
  temizler. Bu nedenle occurrence/run ledger ile per-occurrence recipient ve
  drip-step dispatch persistence içeren reviewer-blocked 056 olmadan recurrence/drip
  çalıştırılamaz. Kalan HTTP/scheduler/worker ve A/B yönetim/kabul yüzeyleri için
  [recurrence/drip teknik handoff'unu](../campaign-recurrence-drip.md) izleyin.
- Şifreli custom-field segmenti veya unavailable async finalizer durumunda
  küçük bir listeyle sonucu “production hazır” diye işaretlemeyin.
- Local profilde `REAL_SEND_ENABLED=false`; accepted kaydı gerçek operatöre
  gönderim veya DLR kanıtı değildir.

### 3.4 Hızlı gönderim ve mesaj izleme

`/send/quick` önizleme ve kabul sözleşmesini kullanır. Gönderimden önce brand,
onaylı header, body uzunluğu/encoding, recipient sonucu, consent, bakiye ve
fiyat özetini doğrulayın.

- Mutation için yeni ve en az 16 karakterlik `Idempotency-Key` gerekir.
- Aynı mantıksal isteği yeniden denerken aynı key ve birebir aynı request
  semantiğini kullanın. Aynı key'i farklı body ile kullanmak
  `idempotency_conflict` üretmelidir.
- HTTP `202`, en az bir logical message ile outbox kaydının commit edildiğini
  söyler; provider kabulü veya delivery değildir.
- Kısmi sonuçta `accepted_count`, `rejected_count` ve her `items[]` kaydını
  ayrı değerlendirin. Geçerli alıcı kümesi tamamen fonlanamıyorsa hiçbir
  geçerli alıcı kabul edilmez ve `402 insufficient_balance` gelir.
- `/messages` ve `/messages/:id` body/destination dönmeyen PII-siz projection
  ve zaman çizelgesidir. Cursor opaque'tır; decode/değiştirme veya başka filtre
  kombinasyonunda tekrar kullanma yapmayın.

Canonical hata ve retry davranışı için
[geliştirici quickstart hata bölümünü](developer-api-quickstart.md#7-canonical-hata-ve-retry)
kullanın.

### 3.5 Consent, RET, inbound ve OTP

- `/consents`: recipient token üzerinden consent lookup ve açık onaylı atomik
  RET uygular. Yerel FakeIYS sonucu canlı İYS kabulü değildir.
- `/inbound`: maskeli source ve normalize keyword/action içeren PII-siz MO
  projection'ıdır. Raw provider payload göstermez.
- `/otp`: kod değerini göstermeden politika ve aggregate metrikleri sunar.
  `/v1/otp/send` ve `/verify` ayrı sözleşmelerdir; 053 OTP challenge/rate/
  idempotency tabloları ile atomik DB store/grant onaylanmamışsa runtime 503
  fail-closed kalır. Genel mesaj endpoint'ini OTP gibi etiketleyerek aşmayın.
- 053 ayrıca customer workspace permission/projection/mutation ve append-only
  audit SQL yüzeylerini içerdiği için açık reviewer onayı olmadan migration
  eklenmez veya production yetkisi verilmez.

### 3.6 Finans ve raporlama

| Alan | Rotalar | Kullanım |
|---|---|---|
| Cüzdan ve ledger | `/wallet`, `/ledger` | Kullanılabilir/ayrılmış bakiye ve append-only hareketleri izleme |
| Ödeme ve fatura | `/payments`, `/invoices` | Canonical durum, belirsiz provider sonucu ve belge metadata izleme |
| Raporlar | `/reports/delivery`, `/reports/cost`, `/reports/compliance` | Bounded filtre, aggregate sonuç ve async export job |

Para alanlarını decimal/minor-unit sözleşmesine göre yorumlayın. Bir ödeme
provider sonucu belirsizse reconciliation olmadan başarılı saymayın. FakePayment
ve FakeInvoice belgeleri fiscal belge değildir. Vergi, katkı payı, kredi/iade ve
e-Fatura/e-Arşiv davranışı yazılı dış karar ve sertifikasyon olmadan production'a
açılamaz.

### 3.7 Geliştirici merkezi ve ayarlar

- `/developers/api-keys`: metadata listeleme, read-only key oluşturma ve revoke.
  Secret yalnız ilk başarılı create yanıtında gösterilir; retry/read ile tekrar
  gelmez.
- `/developers/webhooks`: doğrulanmış endpoint ve delivery sayaçlarını listeler,
  step-up ile disable eder. Webhook create ve secret rotation için production
  secret-store portu henüz yoktur; UI başarı simüle etmez.
- `/developers/smpp`: system metadata, create ve password rotation. Plaintext
  yalnız create/rotate yanıtında bir kez gösterilir.
- `/settings/company`: yasal kimlik salt-okunur; yalnız bounded mesajlaşma
  varsayılanları değişebilir.
- `/settings/team`: mevcut release salt-okunur üyelik/rol projection'ı sunar;
  invite, rol değişimi ve suspend mutasyonu yoktur.
- `/settings/security`: etkin MFA/BFF/CSRF ve fail-closed güvenlik politikasını
  gösterir.
- `/settings/integrations`: secret-free bağlantı metadata'sıdır; credential
  mutasyonu yapmaz.

API, webhook ve SMPP uygulaması için
[geliştirici API quickstart'ını](developer-api-quickstart.md) izleyin.

## 4. Rol ve onay ilkeleri

- Owner geniş tenant yetkisine sahiptir; yine de e-imza, step-up, bağımsız
  onaylayan ve harici karar koşullarını atlayamaz.
- Admin, tenant iş akışlarını yönetebilir fakat sistem rol şablonunu veya
  platform yetkisini kendine veremez.
- Compliance başlık/domain/consent/evidence alanlarına; finance finans
  projection'larına; analyst raporlama projection'larına; developer API/SMPP/
  webhook alanlarına permission kadar erişir.
- Dört-göz işlemde requester ile approver farklı olmalıdır. “Acil” olması
  aynı kişinin iki rolü üstlenmesini meşrulaştırmaz.
- UI'da gizli buton güvenlik kontrolü değildir. Backend permission ve RLS
  reddini bypass edecek doğrudan DB, service-role veya browser değişikliği
  yasaktır.

## 5. Hata, kısmi sonuç ve destek kaydı

Destek kaydına yalnız şu güvenli alanları ekleyin:

- UTC zaman aralığı ve ortam/site;
- `request_id`, canonical `error.code`, HTTP status ve retryable bayrağı;
- route/aggregate türü ile maskeli veya sentetik kaynak kimliği;
- release commit/image digest, migration version ve config checksum;
- kullanıcı rolü/permission adı; kullanıcı e-postası yerine kurum içi maskeli
  destek kimliği;
- tekrarlanabilir adımlar ve beklenen/gerçek sonuç.

Parola, bearer, API key, cookie/CSRF, webhook/SMPP secret, body, tam MSISDN,
provider raw payload veya başka tenant ID'si eklemeyin. `retryable=true` kör
retry izni değildir; mutation aynı mantıksal işlemse aynı idempotency key ile
yeniden denenir.

## 6. Bilinen kapılar

### `REVIEWER-BLOCKED`

- 022/025: nullable e-imza FK/check alanları, IAM v2 RPC/grant geçişi.
- 053: customer workspace permission/policy/projection/audit ile OTP challenge,
  rate, idempotency, HMAC digest/salt, verify/consume, P0 acceptance/outbox ve
  least-privilege grant'ler.
- 054: milyon kampanya expansion job/staging, fenced primary-only RPC'ler,
  NOLOGIN worker rolü ve Compose/Helm/topic wiring.
- 055: şifreli custom-field blind-index tabloları, FORCE-RLS/composite FK,
  atomic write, plaintext-free segment-v2 RPC/grant ve rotation/backfill.
- 056: recurrence/drip occurrence/run ledger, per-occurrence recipient/drip-step
  dispatch persistence ve fenced least-privilege scheduler/worker RPC/grant yüzeyi.
- Local platform membership provisioning/seed. Auth'ta sentetik platform
  kullanıcısı bulunması platform yetkisi oluşturmaz.

### `EXTERNAL-BLOCKED`

Lisanslı şirket/BTK kapsamı, canlı operator/route/header/BXXX kabulü, İYS/KEP/
e-imza hesapları ve hukuki kabul, POS/3DS ve e-belge sertifikasyonu, vergi/
katkı/iade kararı, KVKK/retention/legal-hold kararı, production DNS/TLS/NOC/
on-call, Vault/KMS/HSM credential süreci, bağımsız pentest ve production
backup/restore/DR/yük kanıtı açıktır.

Güncel ve daha ayrıntılı durum için
[uygulama kabiliyet ve kanıt matrisini](../evidence/implementation-capability-matrix.md)
okuyun.

## 7. Kullanıcı kabulü

Bu kılavuz henüz temiz bir owner/admin/finance/compliance/operator/analyst/
developer grubu tarafından baştan sona doğrulanmamıştır. Hermetic
`make test-e2e`, bu yedi rol için birer allowed/denied rota, kritik klavye ve
semantic basics ile 1440×900/390×844 overflow kontrollerini otomatik doğrular;
tam WCAG/assistive-technology, tüm rotalar, gerçek Compose-to-Postgres ve temiz
kullanıcı kabulü değildir. Bu daha geniş kabul için
[release/devir kaydındaki `NOT_RUN` şablonu](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
kopyalanıp aynı immutable release üzerinde doldurulmalıdır. Sonuç ve bağımsız
inceleyici olmadan belge durumu `NOT_RUN` kalır.
