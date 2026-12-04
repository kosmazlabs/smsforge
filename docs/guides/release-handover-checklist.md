# Release ve devir kontrol listesi

**Şablon durumu:** `NOT_RUN`

**Go-live kararı:** `NO-GO` — bu repo snapshot'ında reviewer ve external
kapılar açık, immutable production release/acceptance paketi yok

**Topoloji kararı:** tek writable primary + fencing uygulanmış sıcak yedek;
active-active değildir

Bu dosya planın Faz 9 ve son teslim beklentilerini uygulanabilir bir change,
go/no-go ve sorumluluk devri kaydına dönüştürür. Şablonun varlığı hiçbir satırı
tamamlamaz. Her release adayı için dosyayı ayrı, access-controlled evidence
konumuna kopyalayın; repo içindeki şablonu geçmiş sonuçlarla doldurmayın.

`PASS` yalnız exact immutable release, ham kanıt, bağımsız reviewer ve açık
risk kararıyla yazılır. Blank, “bekleniyor”, unit test, local fake, dry-run veya
tabletop bir production kabul sonucu değildir.

## 1. Release kimliği

| Alan | Değer |
|---|---|
| Kayıt durumu | `NOT_RUN` |
| Change/release ID | `NOT_RUN` |
| Kaynak commit SHA (40 hex) | `NOT_RUN` |
| Çalışma ağacı temiz mi? | `NOT_RUN` |
| Backend/web image index digest | `NOT_RUN` |
| `amd64` / `arm64` platform digest'leri | `NOT_RUN` |
| SBOM/provenance/signature/license referansları | `NOT_RUN` |
| Migration highest version + manifest SHA-256 | `NOT_RUN` |
| Config schema/render checksum | `NOT_RUN` |
| Primary deployment/site ID + epoch | `NOT_RUN` |
| DR deployment/site ID + beklenen epoch | `NOT_RUN` |
| UTC change penceresi | `NOT_RUN` |
| Requester / farklı reviewer | `NOT_RUN` |
| Evidence root URI + manifest SHA-256 | `NOT_RUN` |

Secret, bearer, cookie, API/SMPP/webhook key, full MSISDN, body, raw provider
payload veya belge içeriği bu tabloya/evidence'a yazılmaz. Secret için yalnız
approved store reference, version, fingerprint ve expiry kaydedilir.

## 2. Başlangıç hard-stop kontrolü

Aşağıdakiler açıkken production go-live `NO-GO` kalır.

### 2.1 `REVIEWER-BLOCKED`

| Blok | İstenen açık karar/teslim | Bu şablondaki durum |
|---|---|---|
| 022/025 IAM/e-imza | Nullable e-imza FK/check alanları, IAM v2 RPC/grant geçişinin açık review'u | `NOT_APPROVED` |
| 053 customer/OTP | Tenant permission/policy/projection/audit; challenge/rate/idempotency; versioned HMAC digest/salt; verify/consume; P0 acceptance/outbox; least-privilege grant review'u | `NOT_APPROVED` |
| 054 milyon expansion | NOLOGIN worker rolü; FORCE-RLS job/staging; fenced primary-only RPC grant; Compose/Helm/topic wiring review'u | `NOT_APPROVED` |
| 055 encrypted custom field | Blind-index/predicate-token FORCE-RLS; atomic contact/import write; plaintext-free segment-v2 equality/in/exists RPC/grant; rotation/backfill review'u | `NOT_APPROVED` |
| 056 recurrence/drip | Occurrence/run ledger; per-occurrence recipient/drip-step dispatch persistence; fenced scheduler/worker RPC/grant review'u | `NOT_APPROVED` |
| Platform membership | Global platform rolü için denetlenebilir provisioning; local/production seed yetkisinin açık review'u | `NOT_APPROVED` |

Mevcut snapshot'ta 025 yokluğu, auth runtime verification'da gereken on `_v2`
fonksiyonu eksik bırakarak control/message API readiness ve gateway akışını
fail-closed tutar. RLS/migration ledger, identity veya provider callback gibi
bounded kontrollerin PASS olması tam core E2E, phase exit ya da go-live kanıtı
değildir.

Onay yokken migration numarası doldurulmaz, rezerv dosya değiştirilmez, broad
grant/service-role/browser fallback eklenmez ve local DB'ye elle seed atılmaz.

### 2.2 `EXTERNAL-BLOCKED`

| Kapı | Gerekli kanıt | Durum |
|---|---|---|
| Lisanslı şirket ve BTK kapsamı | Yetkili tüzel kişi, yetki/lisans ve yazılı ürün kapsamı | `NOT_RUN` |
| Operatör/route/header/BXXX | Sözleşme, sertifikasyon, header kaydı, TPS/encoding ve 1.000 mesaj CDR kalibrasyonu | `NOT_RUN` |
| İYS/KEP/e-imza | Canlı hesap/credential, hukuki akış ve uçtan uca acceptance | `NOT_RUN` |
| Ödeme ve e-belge | POS/3DS, e-Fatura/e-Arşiv sözleşme/sertifikasyon ve gerçek kabul | `NOT_RUN` |
| Vergi/katkı/kredi/iade | Mali müşavir/hukuk tarafından effective-dated yazılı karar | `NOT_RUN` |
| KVKK/retention/legal hold | Veri envanteri, aydınlatma/DPA, sınıf bazlı süre ve legal-hold kararı | `NOT_RUN` |
| Production secret/keys | Vault/KMS/HSM, iki kişi yükleme/rotation/recovery ve audit | `NOT_RUN` |
| DNS/TLS/network/NOC | Production DNS, sertifika, allowlist/VPN/egress, NOC/on-call/SLA | `NOT_RUN` |
| Güvenlik | Bağımsız pentest, critical/high closure ve temiz retest | `NOT_RUN` |
| HA/operasyon | Güncel restore, gerçek warm-DR drill, sustained load/chaos ve offline install | `NOT_RUN` |

Bir dış kapı uygulanabilir kapsamı etkiliyorsa owner ve target date olmadan risk
acceptance yapılamaz. Hukuki/mali davranış yazılım ekibince tahmin edilmez.

## 3. Teslim artefakt envanteri

| Artefakt | Repo başlangıç noktası | Release kabulü |
|---|---|---|
| Kaynak ve hızlı başlangıç | [root README](../../README.md) | revision/history + clean-user doğrulaması `NOT_RUN` |
| Mimari/kararlar | [`docs/adr`](../adr/) ve [state machines](../state-machines.md) | reviewer imzası `NOT_RUN` |
| OpenAPI/event/webhook/provider | [`contracts`](../../contracts/) ve [contract docs](../contracts/README.md) | deployed artifact drift kontrolü `NOT_RUN` |
| Migration/RLS/seed | [`supabase`](../../supabase/) | approved reserved migration'lar ve release manifest `NOT_RUN` |
| Compose/Helm/offline | [`deploy`](../../deploy/) | target render/cluster/offline kabulü `NOT_RUN` |
| Config/secret envanteri | [runtime config contract](../../deploy/kubernetes/runtime-configuration-contract.md) | production references/rotation/recovery `NOT_RUN` |
| Dashboard/alarm/runbook | [Grafana config](../../deploy/compose/config/grafana/) ve [runbook index](../runbooks/README.md) | NOC observation/tabletop `NOT_RUN` |
| Backup/restore/DR | [backup runbook](../runbooks/backup-restore.md), [DR template](../evidence/phase-8-dr-drill-template.md) | gerçek target kanıtı `NOT_RUN` |
| Load/chaos/security | [load template](../evidence/phase-8-load-acceptance-template.md) | T39–T41/chaos/pentest `NOT_RUN` |
| Kullanıcı/operasyon/geliştirici | [kılavuz dizini](README.md) | temiz kullanıcı ve eğitim `NOT_RUN` |
| Bilinen riskler | [kabiliyet matrisi](../evidence/implementation-capability-matrix.md) ve [karar kaydı](../compliance/decision-register.md) | owner/date/risk acceptance `NOT_RUN` |

ERD/data dictionary, signed SBOM/provenance/license paketi, eğitim kaydı ve
resmi handover tutanağı eksikse teslim envanteri “complete” yapılamaz.

## 4. Repo ve release doğrulaması

### 4.1 Kaynak ve migration kimliği

```sh
git status --short
git rev-parse HEAD
make migration-integrity
make phase0-check
```

Kabul:

- tam commit SHA immutable/signed release kaydıyla eşleşir;
- working tree temizdir;
- migration highest version + manifest SHA-256 image/config ile bağlanmıştır;
- applied migration değiştirilmemiş, source/database checksum drift yoktur;
- kullanıcı kimliği/commit geçmişi uydurulmamıştır.

Repo henüz ilk güvenilir commit/history taşımıyorsa burada durun; `unknown`
commit ile production evidence üretilmez.

### 4.2 Mevcut kalite kapıları

```sh
make lint
make test-unit
make test-contract
make test-rls
make test-redpanda-topics
make test-golden
make test-e2e
make test-load
make test-deployment
make test-security
```

Her komut için UTC start/end, exact command/env, exit code, raw log URI/hash,
tool/image digest ve reviewer kaydedilir. Hedeflerin sınırı:

- hermetic `test-e2e` gerçek Compose/browser/database kabulü değildir;
- kısa `test-load` T39–T41 değildir;
- render test gerçek Kubernetes CNI/HA/DR değildir;
- security scan bağımsız pentest değildir.

Testi skip/assertion gevşetme, “expected” sonucu başarısızlığa göre değiştirme
veya başka revision kanıtını reuse etme yasaktır.

### 4.3 Multi-architecture ve production values

```sh
make build-multiarch
make verify-production \
  SITE_VALUES=/absolute/reviewed/primary-values.yaml SITE_ROLE=primary
make verify-production \
  SITE_VALUES=/absolute/reviewed/dr-values.yaml SITE_ROLE=dr
```

Values dosyaları secret değeri değil yalnız pre-provisioned Secret referansı
taşır. Floating tag, eksik digest/checksum/readiness, wildcard CIDR/origin,
localhost/fake adapter, unknown site role veya DR'da allowlist dışı replica hard
fail'dir. DR allowlist'i yalnız web=1 ve pasif provider-gateway=1'dir. Static PASS
sonrası gerçek Helm render, policy check, server-side dry run ve CNI deny/allow
probe ayrıca gerekir.

Offline artefakt varsa:

```sh
make offline-verify \
  BUNDLE=/absolute/immutable-release-bundle.tar \
  OPENSSL_BINARY=/absolute/pinned/openssl \
  OPENSSL_SHA256="$APPROVED_OPENSSL_SHA256" \
  TRUSTED_PUBLIC_KEY=/absolute/external/release-public-key.pem \
  TRUSTED_MATERIAL_SHA256="$APPROVED_TRUST_MATERIAL_SHA256"
```

`TRUSTED_CERTIFICATE` yalnız exact pinned certificate trust artefaktıysa
`TRUSTED_PUBLIC_KEY` yerine kullanılır. Bundle imza doğrulaması release-key
onayı/custody/policy veya isolated `amd64` ve `arm64` kurulum yerine geçmez.

## 5. Production ortamı hazırlık kaydı

Her satırı `NOT_RUN`, `PASS`, `FAIL` veya `BLOCKED` ile ve evidence URI/hash ile
doldurun.

| Kontrol | Sonuç | Evidence/reviewer |
|---|---|---|
| Primary ve DR deployment/site/epoch kimliği aynı licensed deployment'a bağlı | `NOT_RUN` | `NOT_RUN` |
| Primary writable; DR yalnız web=1/pasif gateway=1, no public ingress/side-effect/provider Secret | `NOT_RUN` | `NOT_RUN` |
| PostgreSQL/Redis/Redpanda/ClickHouse/S3/OTel external dependency contract hazır | `NOT_RUN` | `NOT_RUN` |
| DNS/TLS/mTLS/allowlist/VPN/egress/default-deny CNI probe | `NOT_RUN` | `NOT_RUN` |
| Secret reference, permission, expiry, rotation/recovery ve iki kişi yükleme | `NOT_RUN` | `NOT_RUN` |
| Migration preflight/lock budget/N-1 upgrade ve runtime integrity | `NOT_RUN` | `NOT_RUN` |
| Backup object lock/checksum/key recovery ve son 31 günde restore | `NOT_RUN` | `NOT_RUN` |
| Observability signal, dashboard, alert route ve named on-call | `NOT_RUN` | `NOT_RUN` |
| Provider/IYS/KEP/e-imza/payment/invoice production fake rejection | `NOT_RUN` | `NOT_RUN` |
| Production S3/Ceph IAM ve bucket policy; TLS/custom CA/exact egress; ClamAV measured engine/signature version, freshness ve readiness | `NOT_RUN` | `NOT_RUN` |
| Canary tenant/route/destination allowlist ve kill/fence doğrulaması | `NOT_RUN` | `NOT_RUN` |

İşlem adımları
[production deployment runbook'unda](../runbooks/phase-8-production-deployment.md),
rollback [release rollback runbook'unda](../runbooks/release-rollback.md) bulunur.

## 6. Kabul senaryoları ve kanıt paketleri

### 6.1 Ürün ve veri gerçeği

Production-benzeri tek immutable release üzerinde en az:

- T1–T22 ve ilgili T23–T50 senaryoları exact plan anlamıyla;
- browser, REST ve inbound SMPP'de aynı server-owned classification/consent/
  header/balance/route sonucu;
- acceptance → outbox → dispatch → provider → DLR → ledger → webhook
  authoritative reconciliation;
- 100-session wallet concurrency ve zero-negative-balance;
- cross-tenant HTTP/RLS/object/browser denial;
- gerçek browser/HTTP signed upload → quarantine → scan → preview/run;
  tenant denial; temiz CSV/XLSX; EICAR/polyglot/zip-bomb ve post-scan
  same-length tamper için authoritative state/write karşılaştırması;
- FakePayment/FakeInvoice ambiguity değil, ilk gerçek invoice/CDR/ledger çift
  kontrolü;
- WORM/evidence retrieval ve legal-hold davranışı

kanıtlanır. Focused test ismi Txx ile aynı olsa bile plan acceptance'ı yerine
geçmez.

### 6.2 Performans ve dayanıklılık

| Seremoni | Zorunlu ölçüm | Durum |
|---|---|---|
| T39 sürekli | 2 saat, 3.000 accepted segment/s + SLO/reconciliation | `NOT_RUN` |
| T40 tepe | 10 dakika, 8.000 accepted segment/s + controlled backpressure/recovery | `NOT_RUN` |
| T41 control-plane | Eşzamanlı Studio/control yükünde data-plane SLO | `NOT_RUN` |
| Companion | N+1/chaos, 1M campaign, DLR burst, %10 webhook timeout | `NOT_RUN` |
| DR | İki bağımsız fence, ölçülen RTO `<=15m`, RPO `<=60s`, reconciliation | `NOT_RUN` |
| Offline | Temiz isolated `amd64` ve `arm64` install/upgrade/rollback | `NOT_RUN` |
| Güvenlik | DAST/SAST/dependency/container/IaC + bağımsız pentest/retest | `NOT_RUN` |

HTTP load driver `acceptance_pass=false` üretir; sonucu elle true yapmayın.
Şablonlar:
[load](../evidence/phase-8-load-acceptance-template.md),
[DR](../evidence/phase-8-dr-drill-template.md),
[offline](../evidence/phase-8-offline-bundle-template.md),
[production release](../evidence/phase-8-production-release-template.md).

## 7. Runbook, destek ve sahiplik devri

### 7.1 Tabletop ve on-call

| Kontrol | Sonuç |
|---|---|
| Her alert'in owner, etki, dashboard ve exact runbook bağı var | `NOT_RUN` |
| P0 tenant leak/split-brain/ledger divergence tabletop | `NOT_RUN` |
| Provider throttle/unknown DLR/outbox/webhook/finance senaryoları | `NOT_RUN` |
| Primary kaybı: iki fence ve aşamalı DR promotion tabletop | `NOT_RUN` |
| Secret exposure ve emergency rotation tabletop | `NOT_RUN` |
| NOC L1/L2/L3, incident commander ve vendor escalation listesi | `NOT_RUN` |
| 7x24 nöbet, SLA/SLO/error-budget ve bakım penceresi yazılı kabul | `NOT_RUN` |

Tabletop sonucu gerçek DR/pentest/load değildir. Runbook listesi
[buradadır](../runbooks/README.md).

### 7.2 Sorumluluk matrisi

İsim yerine kurumun access-controlled person/team ID'sini kullanın.

| Alan | Birincil owner | Yedek | Escalation | Kabul |
|---|---|---|---|---|
| Ürün/tenant desteği | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| NOC/incident command | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Platform/Kubernetes | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| PostgreSQL/backup/DR | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Broker/cache/ClickHouse/S3 | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Security/IAM/secrets | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Compliance/KVKK/IYS/KEP/e-imza | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Finance/payment/invoice/tax | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Provider/operator/vendor | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| Release engineering | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |

## 8. Eğitim ve temiz kullanıcı doğrulama kaydı

Aşağıdaki bölümü her eğitim/kabul oturumu için kopyalayın. Başlangıç durumu
değiştirilmeden önce tüm zorunlu alanlar, ham kanıt ve bağımsız reviewer gerekir.

```markdown
# Eğitim ve temiz kullanıcı doğrulama kaydı

Status: NOT_RUN
Record ID: NOT_RUN
Release commit/image/migration/config identity: NOT_RUN
Environment/topology: NOT_RUN
Material revision: NOT_RUN
UTC start/end: NOT_RUN
Facilitator internal reference: NOT_RUN
Participant role references (no email/PII): NOT_RUN
Independent reviewer reference: NOT_RUN
Evidence root URI + manifest SHA-256: NOT_RUN

## Güvenlik beyanı

- [ ] Kayıt bearer/parola/key/cookie/CSRF/webhook/SMPP secret içermiyor.
- [ ] Kayıt tam MSISDN, body, raw provider payload veya belge PII içermiyor.
- [ ] Yalnız sentetik/allowlisted test verisi kullanıldı.
- [ ] Local fake sonucu canlı/production kabulü olarak etiketlenmedi.

## Senaryo sonuçları

| Persona/senaryo | Beklenen | Sonuç | Evidence | Not |
|---|---|---|---|---|
| Owner: login/BFF/tenant/onboarding/header/contact/campaign/logout | Permission ve fail-closed state doğru | NOT_RUN | NOT_RUN | |
| Admin: tenant yönetimi, bağımsız approval sınırı | Kendi yetkisini yükseltemez | NOT_RUN | NOT_RUN | |
| Finance: wallet/ledger/payment/invoice/report | Fake/fiscal ayrımı ve decimal gerçek doğru | NOT_RUN | NOT_RUN | |
| Compliance: consent/RET/header/domain/audit/evidence | PII-safe ve immutable karar | NOT_RUN | NOT_RUN | |
| Operator: message/detail/inbound ve hata eskalasyonu | Salt-okunur/izinli yüzey | NOT_RUN | NOT_RUN | |
| Analyst: cursor/filter/export/kısmi sonuç | Opaque cursor ve bounded export | NOT_RUN | NOT_RUN | |
| Developer: BFF/API key/idempotency/error/webhook/SMPP | Reveal-once ve retry kuralları | NOT_RUN | NOT_RUN | |
| Platform admin: ops read/review/runbook | Approved membership ve exact mutation | NOT_RUN | NOT_RUN | |
| Cross-tenant/expired/revoked session | Eşit fail-closed denial | NOT_RUN | NOT_RUN | |
| Keyboard-only kritik akış | Focus, label, dialog, error anlaşılır | NOT_RUN | NOT_RUN | |
| Responsive ekranlar | Dar/geniş viewport'ta işlem kaybı yok | NOT_RUN | NOT_RUN | |
| Runbook tabletop | Teşhis/onay/rollback/escalation doğru | NOT_RUN | NOT_RUN | |

## Sorular ve düzeltmeler

| ID | Bulgu/risk | Severity | Owner | Hedef tarih | Retest |
|---|---|---|---|---|---|
| NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN | NOT_RUN |

## Karar

Overall result: NOT_RUN
Accepted roles/scenarios: NONE
Excluded/blocked scenarios: ALL UNTIL EXECUTED
Reviewer decision and UTC: NOT_RUN
Sign-off references: NOT_RUN
```

Sonuç kuralları:

- Bir zorunlu persona/senaryo `NOT_RUN` veya `FAIL` ise overall `PASS` olamaz.
- Platform membership onaysızsa platform-admin satırı `BLOCKED`, overall faz
  kabulü `NOT_RUN/BLOCKED` kalır; seed ile geçilmez.
- 053/054 onaysız OTP/million campaign sonucu `BLOCKED` olarak açık yazılır.
- Eğitime katılım, senaryo başarısı değildir. Her satır için gözlenebilir sonuç
  ve evidence gerekir.
- Video/screenshot PII/secret riskine karşı redaction review olmadan tutulmaz.

Kullanılacak materyaller:
[müşteri yöneticisi](customer-admin-guide.md),
[platform operasyonları](platform-operations-guide.md),
[geliştirici quickstart](developer-api-quickstart.md),
[yerel kurulum](local-install-and-validation.md).

## 9. Go/no-go toplantısı

Toplantı öncesi change freeze uygulanır; release identity ve evidence manifest
değişirse tüm karar yeniden yapılır.

| Karar alanı | Owner kararı | Reviewer kararı | Evidence |
|---|---|---|---|
| Ürün/tenant izolasyonu | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| Compliance/legal | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| Finance/fiscal | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| Provider/integrations | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| Security/pentest | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| SRE/capacity/DR/restore | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| NOC/support/training | `NO-GO` | `NOT_RUN` | `NOT_RUN` |
| Final executive/legal change authority | `NO-GO` | `NOT_RUN` | `NOT_RUN` |

Tek bir hard-stop `NO-GO` üretir. Risk acceptance yalnız yazılı owner,
scope/expiry/compensating control ve yetkili reviewer ile yapılabilir; critical
tenant isolation, split-brain, ledger, secret veya legal gate bypass edilemez.

## 10. Onay sonrası aşamalı rollout

Yalnız tüm hard-stop'lar kapalı ve final `GO` varsa:

1. `database`: external stores/epoch hazır; app replica ve side effect yok.
2. `api`: control/message API ve web; provider/async zero.
3. `provider-canary`: yalnız onaylı canary tenant/route/destination; submit +
   DLR + consent/header/balance/ledger doğrulaması.
4. `provider`: canary kabulünden sonra normal provider/SMPP kapsamı.
5. `async`: outbox/scheduler/webhook/payment/invoice/reporting en son.

Her aşama ayrı reviewed values/render/evidence ve rollback kararı taşır; otomatik
zincirlenmez. Canary sonucu belirsizse genişleme durur. Rollback'te önce external
side effect/provider route fence edilir; DB migration otomatik geri alınmaz.

## 11. İlk finansal kontrol ve hypercare

İlk gerçek invoice ve provider CDR için iki farklı kişi şu üçlü gerçeği
karşılaştırır:

```text
message/attempt + provider CDR + immutable ledger/invoice
```

Segment, encoding, canonical DLR, fiyat snapshot, para birimi, vergi/katkı,
refund/reversal ve unknown outcome farkları kapanmadan trafik genişletilmez.

En az 14 günlük hypercare kaydı:

| Gün | Trafik/canary kapsamı | SLO/error budget | Queue/DLQ/webhook | CDR/ledger/invoice | Incident/risk | İş + teknik reviewer |
|---|---|---|---|---|---|---|
| 1 | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |
| 2–14 | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` | `NOT_RUN` |

Hypercare çıkışı için açık P0/P1, critical/high security, unexplained ledger/CDR,
split-brain/fencing, restore veya legal compliance sorunu olmamalıdır. Medium/
operasyon riskleri owner ve terminli maintenance backlog'a devredilir.

## 12. Nihai devir tutanağı

| Kabul | Durum |
|---|---|
| Kaynak/release/evidence package teslim alındı | `NOT_RUN` |
| Config/secret owner ve rotation/recovery sorumluluğu devredildi | `NOT_RUN` |
| Runbook/dashboard/alert/on-call erişimi ve tabletop tamamlandı | `NOT_RUN` |
| Müşteri, platform, finans, operasyon ve geliştirici eğitimi kabul edildi | `NOT_RUN` |
| Provider/legal/fiscal sertifikasyon ve sözleşme kanıtı teslim edildi | `NOT_RUN` |
| Backup/restore/DR/load/security/pentest raporları kabul edildi | `NOT_RUN` |
| Bilinen risk, bakım takvimi, SLA ve vendor escalation kabul edildi | `NOT_RUN` |
| Hypercare tamamlandı ve steady-state owner teslim aldı | `NOT_RUN` |

Devir veren, devir alan, security/compliance/finance/SRE reviewer ve yetkili
change authority imza referansları `NOT_RUN` kaldığı sürece destek/bakım
sorumluluğu yazılı devredilmiş sayılmaz. Güncel repo durumu
[uygulama kabiliyet ve kanıt matrisinden](../evidence/implementation-capability-matrix.md)
yeniden kontrol edilmelidir.
