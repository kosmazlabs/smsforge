# Platform operasyonları kılavuzu

**Belge durumu:** repo yüzeylerine göre hazırlanmış operasyon rehberi;
platform-admin kullanıcı kabulü ve tabletop `NOT_RUN`

**Topoloji:** tek writable `production-primary` + fencing uygulanmış sıcak
yedek `production-dr`; active-active değildir

**Yetkili kaynaklar:** [platform ops handler](../../internal/controlapi/platformops/handler.go),
[web modül kataloğu](../../apps/web/src/features/operations/module-catalog.ts),
[runbook dizini](../runbooks/README.md)

Bu kılavuz salt-okunur teşhis, sınırlandırılmış review mutasyonları, olay
yönlendirmesi ve release sorumluluklarını anlatır. Sağlayıcı drain, route kill
switch, DLQ replay, incident mutation, sistem kapısı değişikliği veya tenant
impersonation için mevcut olmayan bir endpoint'i doğrudan DB/console komutuyla
taklit etmez.

## 1. Platform kimliği ve kritik yerel blok

Yerel GoTrue fixture'ı
`platform-admin@sms.example.invalid` sentetik Auth kullanıcısını oluşturur.
Ancak bu release platform membership provisioning/seed'i içermez. Dolayısıyla
Auth login başarısı `/ops/*` yetkisi veya `GET /v1/admin/ops/session` başarısı
demek değildir.

Bundan daha erken bir hard-stop da vardır: reviewer-blocked 025 mevcut migration
dizisinde yoktur. PostgreSQL auth runtime verification 11 exact function imzası
bekler ve mevcut katalog bunların 10 `_v2` imzasını içermez. Bu kontrol control/
message API readiness sırasında çalıştığı için mevcut snapshot'ta platform
oturumu ve gateway akışı fail-closed kalır. Fresh 45/45 migration/RLS PASS,
bounded login veya provider smoke başarısı bu core E2E eksikliğini kapatmaz.

Bu açık `REVIEWER-BLOCKED` durumdur:

- platform rolü browser metadata'sından veya JWT claim'inden kabul edilmez;
- tenant owner üyeliği platform rolüne dönüştürülmez;
- local DB'ye elle membership/seed eklenmez;
- `service_role` browser'a veya operatöre verilmez;
- yalnız açıkça onaylanmış, denetlenebilir provisioning tasarımı ve server-side
  global platform membership kontrolü uygulanabilir.

Onay yokken platform ekranlarının fail-closed olması beklenen davranıştır.
Kılavuzun geri kalanı yetkili bir platform oturumu sağlandıktan sonraki işletim
sözleşmesini tanımlar; mevcut yerel ortamda tamamlanmış kabul iddiası değildir.

## 2. Rol ve oturum sınırı

Web manifestindeki platform rollerinin görünürlük kapsamı:

| Rol grubu | Rota örnekleri | Amaç |
|---|---|---|
| Genel platform | `/ops/overview`, `/ops/tenants`, `/ops/tenants/:id` | PII-siz genel durum ve tenant risk metadata |
| Operasyon | `/ops/providers`, `/ops/routes`, `/ops/traffic`, `/ops/queues`, `/ops/dlq`, `/ops/incidents` | Mesaj/data-plane teşhisi |
| Uyum | `/ops/onboarding`, `/ops/header-reviews`, `/ops/content-reviews`, `/ops/iys`, `/ops/kep`, `/ops/esign`, `/ops/evidence` | İnceleme ve compliance evidence |
| Finans | `/ops/pricing`, `/ops/taxes`, `/ops/payments`, `/ops/invoices`, `/ops/settlements` | Finansal gerçek ve dört-göz kararlar |
| Audit | `/ops/audit`, `/ops/evidence` | Append-only PII-siz audit/evidence metadata |
| Platform owner/admin | `/ops/system` | Salt-okunur deployment/config gate gerçeği |

`allowedRoles` yalnız navigasyon görünürlüğüdür. `GET
/v1/admin/ops/session` server-side platform membership, rol, permission ve
geçerlilik süresini yeniden çözer. Tenant selector platform rolü yaratmaz.
Platform session başka tenant'ın verisini görebilmek için genel yetki değildir;
her kaynak PII-safe, allowlist metadata ile sınırlıdır.

Mutationlarda BFF cookie kullanılıyorsa exact `Origin`, session-bound
`X-CSRF-Token`, yeni `Idempotency-Key` ve gereken step-up zorunludur. Dört-göz
işlemde requester/approver farklı kişiler olmalıdır.

## 3. Operasyon konsolunun gerçek yüzeyi

### 3.1 Canlı salt-okunur read-model'ler

`GET /v1/admin/ops/{resource}` yalnız aşağıdaki allowlist kaynakları kabul eder:

```text
overview, tenants, onboarding, header-reviews, content-reviews,
iys, kep, esign, providers, routes, traffic, queues, dlq,
audit, evidence, incidents, system
```

Tenant ayrıntısı için ayrı `GET /v1/admin/ops/tenants/{tenant_id}` bulunur.
Liste endpoint'leri bounded limit/cursor kullanır; cursor HMAC-authenticated ve
opaque'tır. Raw provider payload, mesaj body, tam destination, profile PII,
secret/ref değeri veya başka tenant'a ait ayrıntı gösterilmez.

| Kaynak | Okunan gerçek | Bu release'te olmayan mutasyon |
|---|---|---|
| `overview` | deployment, queue/DLQ/incident özeti | otomatik düzeltme |
| `tenants` | durum, risk, onboarding metadata | suspend/resume ve impersonation |
| `providers` | gerçek submit-attempt health/capacity/circuit metadata | drain/credential/route değişikliği |
| `routes` | submit-attempt kaynaklı route ataması/canary metadata | öncelik veya kill-switch değişikliği |
| `traffic` | PII-siz canonical trafik projection'ı | export veya trafik taşıma |
| `queues` | transactional outbox derinlik/yaş/lease metadata | consumer pause/resume |
| `dlq` | payload içermeyen dead-letter/unknown-DLR metadata | replay/delete |
| `incidents` | immutable incident audit kayıtları | incident create/update/close |
| `system` | deployment kimliği ve config-owned gate durumu | fake global/site/route switch |

UI'da “unavailable” veya devre dışı buton görülmesi ürünün güvenli durumudur.
Eksik mutation'ı SQL update, broker offset atlama, doğrudan provider çağrısı ya
da feature flag uydurarak tamamlamayın.

### 3.2 Mevcut kontrollü review mutasyonları

Aşağıdaki üç server-side mutation canlı contract/handler yüzeyidir:

```text
POST /v1/admin/onboarding/applications/{application_id}/reviews
POST /v1/admin/compliance/headers/{header_id}/reviews
POST /v1/admin/compliance/domains/{domain_id}/reviews
```

Güvenli uygulama sırası:

1. İlgili queue/read-model'i okuyun; hedef tenant'ı client header/body'den
   değil hedef kayıttan türetin.
2. Belge/object tarama ve required evidence metadata'sını doğrulayın. Belgenin
   kendisini operasyon kaydına kopyalamayın.
3. Güncel step-up ve exact permission'ı doğrulayın.
4. Yeni request/idempotency kimliği, allowlist decision, reason code ve policy
   version ile işlemi gönderin.
5. Response'taki immutable `review_id`, `target_id`, `request_id`, `replayed`
   ve `created_at` alanlarını PII içermeden kaydedin.
6. Aynı mantıksal isteğin belirsiz sonucunda aynı idempotency key/body ile
   retry edin. Farklı kararı aynı key ile göndermeyin.
7. Target state ve append-only audit olayını bağımsız okuyup doğrulayın.

Bu üç işlem provider/route/system yetkisi vermez. E-imza, İYS ve KEP ops
ekranları şu anda secret-free metadata read-model'idir; canlı dış sistem
mutation'ı değildir.

### 3.3 Finansal platform işlemleri

Admin pricing/tax ve settlement OpenAPI yüzeyleri bulunmaktadır. Bunlar yalnız
server-side permission, taze step-up, reason/evidence, effective date ve farklı
approver koşulları karşılandığında kullanılabilir. Vergi/katkı/iade kuralı için
yazılı dış karar yoksa işlem fail-closed kalmalıdır.

- Fiyat/vergi sürümünü geçmişe etkili değiştirmeyin.
- Ledger, hold, payment veya invoice tablosunu elle düzeltmeyin.
- Belirsiz payment/invoice/provider sonucu reconciliation ile çözülmeden
  “başarılı” saymayın.
- Mutabakat farkını kabul/dispute etmek finansal gerçeği silmez; immutable karar
  ve delil üretir.

Ayrıntı için [finansal mutabakat runbook'unu](../runbooks/finance-reconciliation.md)
ve [finans invariantlarını](../finance-invariants.md) kullanın.

## 4. Olay teşhis akışı

Her olayda önce salt-okunur ve PII-safe teşhis yapın:

1. UTC başlangıç zamanı, release image digest, migration version/checksum,
   deployment/site ID ve current epoch'i kaydedin.
2. `/ops/overview` ve ilgili read-model üzerinden etki/queue/provider/canonical
   reason code'u bulun. Dashboard ve telemetry sinyalini aynı release/site
   boyutunda ilişkilendirin.
3. Mesaj body, destination, provider raw payload veya credential almadan
   `request_id`, generated connection/event/resource ID ve aggregate sayılarıyla
   daraltın.
4. Doğru runbook'u seçin. Mutasyon bölümüne geçmeden incident commander ve
   gereken iki kişi onayını kaydedin.
5. Her değişiklikten sonra invariant, rollback ve reconciliation sonucunu
   doğrulayın. Başarısızsa durun; başka runbook'a rastgele geçmeyin.
6. Postmortem/action kayıtlarında raw secret/PII değil fingerprint, version,
   canonical code ve immutable evidence URI/hash kullanın.

Redpanda consumer guard'ı en fazla iki fetch'i eşzamanlı tutar; izin verilen en
büyük poll değerinde hard aggregate broker-response tavanı 36.25 MiB'dir ve
broker sayısıyla büyümez. Platform producer'ları `NoCompression`, topic'ler
`compression.type=producer` kullanır; consumer gzip/snappy/lz4/zstd batch'i
decompression allocation olmadan fail-closed reddeder. Franz-go codec-none için
custom decompressor çağırmadığından vendored parser, record-slice boyutlamasından
önce exact record/key/value/header framing ile declared/actual count eşitliğini
allocation-free tarar. Yalnız malformed veya count-mismatch batch reddedilir;
structurally valid batch için project-specific hard record-count cap yoktur. Bu
bir client safety bound'udur; parsed record/object heap, backlog, lag veya
production kapasite kanıtı değildir. Olayda heap/GC ve consumer lag'i ayrıca
ölçün.

### Runbook yönlendirme tablosu

| Sinyal | Yetkili prosedür |
|---|---|
| API accepted fakat outbox/broker ilerlemiyor | [API, outbox ve Redpanda kesintisi](../runbooks/api-outbox-redpanda-outage.md) |
| Provider throttle/reconnect/SMPP sorunu | [Sağlayıcı throttling, failover ve SMPP](../runbooks/provider-throttle-failover-smpp.md) |
| Unknown/gecikmiş DLR | [Bilinmeyen veya gecikmiş DLR](../runbooks/unknown-delayed-dlr.md) |
| İYS kesintisi veya toplu RET | [İYS kesintisi, toplu RET ve mevzuat durdurması](../runbooks/iys-outage-bulk-ret.md) |
| Webhook retry/DLQ artışı | [Webhook retry storm](../runbooks/webhook-retry-storm.md) |
| PostgreSQL WAL/disk/replication | [PostgreSQL WAL ve disk baskısı](../runbooks/postgres-wal-disk-pressure.md) |
| Redis/ClickHouse gecikmesi | [Redis kaybı ve ClickHouse gecikmesi](../runbooks/redis-loss-clickhouse-delay.md) |
| S3/object lifecycle | [Nesne depolama kesintisi](../runbooks/object-storage-outage.md) |
| OTel signal kaybı | [Telemetry pipeline](../runbooks/telemetry-pipeline.md) |
| Secret/certificate/API key | [Sertifika ve anahtar rotasyonu](../runbooks/certificate-key-api-key-rotation.md) |
| Tenant veri sızıntısı/abuse | [Tenant veri sızıntısı ve kötüye kullanım](../runbooks/tenant-data-leak-abuse.md) |
| KVKK veya legal hold | [KVKK talebi ve legal hold](../runbooks/kvkk-request-legal-hold.md) |
| Release regresyonu | [Release rollback ve forward-fix](../runbooks/release-rollback.md) |

## 5. Production ve sıcak-yedek işletimi

Normal durumda yalnız `production-primary` writable ve external-side-effect
aktif olabilir. `production-dr` sıcak yedekte exact bir statik web ve bir pasif
provider-gateway replica çalışır; diğer uygulama replica sayıları sıfırdır.
Public write/provider/SMPP/scheduler/outbox/webhook/payment/invoice/reporting
kapalıdır. Pasif gateway provider/payload/webhook/runtime Secret almaz; yalnız
ayrı dependency Secret'larından DB/OTel key'leri ve cluster DNS + en fazla dört
dar private DB/OTel CIDR egress'i alır.

DR promotion:

- otomatik değildir;
- gerçek incident, farklı requester/approver ve iki bağımsız fence gerektirir;
- old primary write/provider erişimi belirsizse durur;
- replication lag bilinmiyorsa veya 60 saniyeyi aşıyorsa durur;
- `database → api → provider-canary → provider → async` aşamalarından birini
  tek onayla ilerletir;
- eski primary'yi otomatik geri açmaz; failback yeni bir DR işlemidir.

Yetkili adımlar
[sıcak-yedek promotion runbook'undadır](../runbooks/phase-8-dr-promotion.md).
Lokal validator veya tabletop sonucu ölçülmüş RTO/RPO değildir. RTO `<=15m` ve
RPO `<=60s` yalnız ham zaman/LSN/reconciliation içeren gerçek drill/incident
kanıtından değerlendirilir.

## 6. Release, canary ve rollback

Production deployment [aşamalı deployment runbook'una](../runbooks/phase-8-production-deployment.md)
göre yapılır:

1. Signed immutable digest, SBOM/signature, migration manifest ve config
   checksum'u bağlayın.
2. External dependency readiness ve secret **referanslarını** doğrulayın;
   değerleri values/Git/ticket içine koymayın.
3. NetworkPolicy enforcement'ı gerçek CNI deny/allow probe ile kanıtlayın.
4. `database`, sonra `api`, tek route `provider-canary`, `provider`, en son
   `async` aşamasını ayrı change/review ile uygulayın.
5. Canary submit + DLR, nonterminal/outbox/webhook ve ledger reconciliation
   geçmeden kapsamı genişletmeyin.
6. Regresyonda önce side effect'i ve provider route'u fence edin; yalnız imzalı,
   schema-compatible digest'e dönün. Production migration'ı otomatik geri
   almayın.

Repo komutlarının çalışması tek başına production kabulü değildir. Tam
go/no-go/devir adımları
[release ve devir kontrol listesinde](release-handover-checklist.md) tutulur.

## 7. Güvenli operasyon kaydı

Her olay/change kaydı en az şunları içermelidir:

- non-secret incident/change ID, requester, farklı approver ve UTC zamanları;
- environment, deployment/site/epoch, immutable release ve migration/config
  kimliği;
- etki, canonical reason code, PII-siz aggregate metrik ve request/event ID;
- seçilen runbook sürümü ve exact komutlar/exit code'lar;
- önce/sonra invariant, rollback kararı ve reconciliation sonucu;
- immutable evidence URI/hash ve unresolved risk owner/tarihi.

Şunları içermez: token/parola/key/cookie, raw Secret, tam MSISDN/body, KEP/e-imza
belgesi, raw provider DLR/MO, ödeme aracı veya tenant profil PII.

## 8. Açık bloklar ve devir durumu

`REVIEWER-BLOCKED`: 022/025 e-imza/IAM v2; 053 customer/OTP DB yüzeyi; 054
milyon expansion rol/RPC/deployment wiring; 055 encrypted custom-field
blind-index persistence/RPC/grants; 056 recurrence/drip occurrence/run ve
per-occurrence dispatch persistence; platform membership provisioning. Bu
değişiklikler review onayı olmadan runbook bypass'ıyla eklenmez.

`EXTERNAL-BLOCKED`: lisanslı şirket ve BTK kapsamı; operator/IYS/KEP/e-imza/
ödeme/e-belge credentials/sertifikasyonu; vergi/KVKK kararları; DNS/TLS/NOC/
on-call; production Vault/KMS/HSM; signed artifact/SBOM; bağımsız pentest;
uzun yük/chaos; güncel restore ve gerçek DR drill.

Platform-admin eğitimi, runbook tabletop, on-call kabulü ve sorumluluk devri
henüz çalıştırılmamıştır. `NOT_RUN` kaydı
[handover şablonunda](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
PASS'e çevrilmeden bu kılavuz go-live kanıtı olarak kullanılamaz.
