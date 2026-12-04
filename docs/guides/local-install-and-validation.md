# Yerel kurulum ve doğrulama

**Belge durumu:** repo komutlarına göre kurulum prosedürü; bu belge
hazırlanırken temiz makinede tam akış `NOT_RUN`

**Kapsam:** local/CI Compose fixture; production kurulum prosedürü değildir

**Yetkili kaynaklar:** [Makefile](../../Makefile),
[Compose README](../../deploy/compose/README.md),
[Compose bootstrap](../../deploy/compose/bin/bootstrap.sh)

Bu prosedür tek bir geliştirici makinesinde frontend, Go deployable'ları,
Supabase/PostgreSQL 17, Redis, Redpanda, S3 fixture ve seçili bağımlılıkları
çalıştırır. Local stack gerçek uygulama kodunu kullanır fakat gerçek gönderimi
kapalı tutar ve dış entegrasyonları fake/mock seçer. Local yeşil sonuç HA,
restore, performans, hukuki kabul veya production go-live anlamına gelmez.

## 1. Güvenlik sınırı

- Komutları repo kökünde çalıştırın.
- Raw `docker compose` yerine `make` veya `deploy/compose/bin/compose.sh`
  wrapper'ını kullanın; wrapper local guard ve secret taramasını uygular.
- `deploy/compose/.local/.env` ve `demo-credentials.env` secret içerir. Her ikisi
  mode `0600`, parent dizin mode `0700` olmalıdır.
- Secret değerini `echo`, `env`, `set -x`, shell history, process argv, log,
  screenshot, ticket veya evidence içine koymayın.
- `service_role`, PostgreSQL superuser veya runtime database password browser'a
  verilmez.
- Mevcut named volume'ları koruyun. `reset-local` ve `rotate-local-secrets`
  destructive'tir; yalnız açık confirmation ile kullanılır.

## 2. Ön koşullar

- Linux `amd64` veya `arm64`;
- Docker **Server Engine `28.0.0+`** ve Docker Compose plugin `2.24.4+`;
- GNU Make, Git, OpenSSL, curl, jq, Python 3 + PyYAML;
- core için en az yaklaşık 20 GB boş disk; full/observability daha fazla ister;
- image/toolchain indirmek için ilk kurulumda ağ ve registry erişimi.

Host'a Go, Node veya pnpm kurmak gerekmez. Sabit araçlar container içinde:

| Araç | Repo varsayılanı |
|---|---|
| Go | `golang:1.26.7-bookworm` |
| Node | `node:24.19.0-bookworm-slim` |
| pnpm | `11.23.0` |
| PostgreSQL/RLS harness | `supabase/postgres:17.6.1.136` |

Ön kontrol salt-okunurdur:

```sh
make doctor
```

Docker daemon erişilemiyor, server Engine/Compose eski, mimari desteklenmiyor
veya `DOCKER_HOST`/aktif context TCP ya da SSH gibi remote bir endpoint'e
gidiyorsa burada durun. Yerel fixture yalnız `unix:///...` Docker endpoint'ini
kabul eder. Unix socket'in operatör tarafından remote daemon'a proxy edilmediği
CLI ile ispatlanamaz; böyle bir proxy kullanmayın. Disk uyarısını yok sayarak
yarım bootstrap üretmeyin.

## 3. Profil seçimi

| Profil | Amaç | Not |
|---|---|---|
| `core` | Günlük ürün/API geliştirme | PostgreSQL/Auth/REST/Storage/Redis/Redpanda/S3, app servisleri, web, gateway; ClamAV scan worker yok |
| `full` | Geniş yerel entegrasyon | Core + Studio/Realtime/Functions/Meta/ClickHouse/Mailpit/ClamAV ve rapor/archive worker'ları |
| `test` | İzole CI fixture | Unique `COMPOSE_TEST_RUN_ID`, rastgele host portları ve tmpfs state gerekir |
| `observability` | Telemetry geliştirme | Full + OTel Collector/Prometheus/Loki/Tempo/Grafana |
| `offline` | Önceden hazırlanmış bundle | Pull `never`, build yok; eksik image fail-closed |

İlk kullanıcı doğrulaması için `core` seçin. Virüs tarama, reporting/archive veya
Studio bekleyen senaryoda `full`; telemetry çalışmasında `observability`
kullanın. `test` profilini ortak sabit ID ile paralel çalıştırmayın.

## 4. Toolchain ve dependency hazırlığı

İlk ağ bağlantılı hazırlık:

```sh
make toolchain-pull
make deps
```

`make deps` lock'lu frontend graph'ını repo içindeki ignored cache'e koyar.
Başarılı ilk indirmeden sonra ağ kullanımını yasaklayarak doğrulayabilirsiniz:

```sh
OFFLINE=1 make deps
```

Bu komutun başarılı olması tam offline production bundle kabulü değildir.
Offline release için ayrı
[offline kurulum runbook'u](../runbooks/phase-8-offline-install.md) ve
[kanıt şablonu](../evidence/phase-8-offline-bundle-template.md) gerekir.

## 5. Config/secret hazırlama ve bootstrap

Container başlatmadan guarded config ve random local secret üretin:

```sh
make prepare-local PROFILE=core
```

Bu adım idempotent'tir; var olan geçerli secret'ı sessizce döndürmez. Partial
veya yanlış permission'lı auth/secret seti fail-closed olur.

Kimlik bilgisi dosyasının yalnız yolunu ve mode'unu doğrulayın:

```sh
credential_path="$(make --no-print-directory local-credentials-path)"
stat -c '%a %n' "$credential_path"
```

Beklenen mode `600`'dür. Dosyanın içeriğini doğrulama çıktısına basmayın.
Bootstrap şu üç yerel credential'ı random üretir ve yalnız bu dosyada tutar:
ortak demo parola, read-only local API key ve local SMPP parolası. SQL yalnız
hash/digest alır.

Mevcut snapshot'ta reviewer-blocked 025 migration mevcut değildir. Control ve
message API readiness; BFF session, API key ve aktif membership `_v2`
yüzeylerinin tamamını doğrular. Eksik yüzey nedeniyle bootstrap'ın uygulama
health aşamasında fail-closed kalması beklenir. Bu nedenle aşağıdaki komut,
025 onayı/migration integrity/runtime verification tamamlanana kadar hedef
prosedür ve negatif integrity kontrolüdür; PASS beklemeyin:

```sh
make bootstrap PROFILE=core
```

Hedef bootstrap sırası:

1. host/Compose kontrolü ve local guard;
2. config/secret ve ES256/JWKS doğrulaması;
3. PostgreSQL ve Auth health;
4. project migration ve checksum ledger;
5. least-privilege runtime login rolleri;
6. sabit sentetik GoTrue kullanıcıları;
7. hash-only local seed;
8. app/web/dependency container build ve health;
9. migration/role/auth-user/seed replay ile idempotency doğrulaması.

Son satırın başarılı olması yalnız bu bootstrap çalışmasını anlatır. Tam ürün
ve production kabulü değildir. Servis durumunu secret environment göstermeden
okuyun:

```sh
deploy/compose/bin/compose.sh core ps
```

## 6. Çalışan stack doğrulaması

### 6.1 Endpoint ve database kimliği

Yerel endpoint'ler:

| Yüzey | Adres |
|---|---|
| Web | <http://app.sms.localhost:8080> |
| API gateway | <http://api.sms.localhost:8080> |
| Supabase gateway | <http://127.0.0.1:54321> |
| PostgreSQL/Supavisor | `127.0.0.1:54322` |
| Transaction pooler | `127.0.0.1:6543` |
| Tenant SMPP | `127.0.0.1:2775` plaintext, local-only |
| Provider callback fixture | `127.0.0.1:58084`, authenticated local-only |

Health ve migration ledger:

```sh
curl --fail --silent --show-error \
  'http://api.sms.localhost:8080/_health/control/ready'
make migrate-status PROFILE=core
```

Compose Caddy, dış `/_health/control/ready` rotasını control API'nin iç
`/health/ready` probe'una rewrite eder. Public OpenAPI'deki doğrudan uygulama
probe'u `/health/ready` olsa da gateway üzerinden Supabase'e düşebilecek farklı
bir path'i “alternatif” diye kullanmayın.

Health `200` tek başına RLS, login veya message pipeline kanıtı değildir.

### 6.2 Auth ve tenant izolasyonu smoke

```sh
make smoke-local-identities PROFILE=core
```

Script protected credential dosyasından gerçek password login yapar, server-side
membership'i kontrol eder ve cross-tenant denial bekler. Parolayı basmaz.

Platform kullanıcı notu: Auth fixture
`platform-admin@sms.example.invalid` kullanıcısını oluşturur fakat onaylı
platform membership seed/provisioning yoktur. `/ops/*` erişiminin fail-closed
olması beklenir; elle seed eklemeyin.

### 6.3 Provider callback replay smoke

```sh
make smoke-provider-callback PROFILE=core
```

Bu local fixture HMAC/replay/persistence davranışını doğrular. Mock callback'in
başarısı canlı Telnyx/Türk operatör submit/DLR sertifikasyonu değildir.

### 6.4 Browser kontrolü

Mevcut snapshot'ta auth adapter 11 exact runtime function imzası bekler;
reviewer-blocked 025 yokken bunların 10 `_v2` imzası mevcut değildir. Fresh
45/45 migration/RLS PASS veya password-login smoke bunu tamamlamaz; control/
message API readiness ile gerçek Compose browser BFF exchange'i fail-closed
kalır. 025 açık review ile uygulanıp runtime integrity doğrulanmadıkça aşağıdaki
kontrolün sonucunu
`BLOCKED/NOT_RUN` tutun; hermetic `make test-e2e` ile kapatmayın.

<http://app.sms.localhost:8080> üzerinde owner kullanıcısıyla doğrulanacak hedef
akış:

1. login ve tenant context;
2. dashboard/onboarding/contact/list/import route render;
3. quick-send preview ve gerçek gönderim kapalı durumu;
4. messages PII-siz liste/cursor;
5. logout ve eski session reddi

kontrol edilir. Parolayı yalnız mode-0600 dosyadan kullanıcı olarak girin;
browser devtools kaydını paylaşmayın. Bu manuel kontrolü tamamlamadan PASS
yazmayın. Owner/admin/finance/compliance/operator/analyst/developer matrisi
[handover şablonuyla](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
ayrı kaydedilir.

### 6.5 Diagnostic HTTP load

025 sonrası runtime-surface verification'ı geçmiş sağlıklı core stack üzerinde:

```sh
make phase8-load-preflight
```

Helper login body, response ve bearer'ı mode-0600 geçici dizinde tutar; bearer
process argv/env/log/evidence içine girmez. Driver gerçek HTTP acceptance sayar
fakat `acceptance_pass=false` üretir. Bu kısa preflight T39/T40/T41 veya
3.000/8.000 segment/s kanıtı değildir.

Mevcut snapshot 025 nedeniyle bu önkoşulu karşılayamaz; sonucu
`BLOCKED/NOT_RUN` tutun. API readiness sağlanmadan üretilen hermetic veya
sentetik sayı sustained-load kanıtı değildir.

Authoritative transactional/OTP lane eksikse driver requested class spoof
etmeden fail-closed olmalıdır. Sonucu PASS'e çevirmeyin; gerçek profil ve kanıt
kuralları [load acceptance şablonundadır](../evidence/phase-8-load-acceptance-template.md).

## 7. Repo kalite kapıları

Hazırlanmış dependency/toolchain ile tüm mevcut repo kapıları:

```sh
make test-all
```

Bu hedef sırasıyla lint, unit/race/frontend, OpenAPI/AsyncAPI/provider/webhook
contract, fresh PostgreSQL 17 RLS saldırıları, isolated Redpanda topic,
encoding golden, hermetic browser auth, kısa load diagnostic, deployment ve
security taramalarını kapsar. Çıktıyı exact command, UTC başlangıç/bitiş, exit
code, revision ve tool/image digest ile kaydedin.

Tekil teşhis hedefleri:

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

Sınırlar:

- `make test-e2e` hermetic browser fixture'dır; Compose-to-Postgres browser
  kabulü değildir.
- `make test-load` kısa in-process diagnostic'tir; sustained load değildir.
- `make test-deployment` schema/render doğrular; gerçek cluster/CNI/DR değildir.
- `make test-security` bağımsız pentest/retest değildir.
- Bir test fail ederse skip/assertion gevşetme veya expected dosyasını körlemesine
  güncelleme yapmayın.

Multi-architecture build ayrı ve maliyetli kapıdır:

```sh
make build-multiarch
```

Başarı halinde bile production için platform digest, imza, SBOM, provenance,
license ve offline import kanıtı ayrıca gerekir.

## 8. Günlük lifecycle

Başlatma/durdurma ve log:

```sh
make up PROFILE=core
make logs PROFILE=core SERVICE=control-api
make down PROFILE=core
```

`down` named volume ve generated secret'ları korur. Logların PII-safe olması
tasarım gereğidir; yine de paylaşmadan önce secret/PII taraması yapın ve tüm
container environment'ını dump etmeyin.

Migration/seed işlemlerini wrapper ile yapın:

```sh
make migrate-status PROFILE=core
make migrate-up PROFILE=core
make seed PROFILE=core
```

Applied migration dosyasını değiştirirseniz checksum drift fail eder. Yeni
migration gerekir; production DB'ye elle DDL uygulamayın.

## 9. Backup ve restore doğrulaması

Backup hedefi mevcut, erişim kontrollü bir dizin olmalıdır:

```sh
make backup-local PROFILE=core BACKUP_DIR=/absolute/controlled/backup-dir
```

Üretilen checksummed `.tar` dosyasını isolated PostgreSQL 17'ye restore edin:

```sh
make restore-verify BACKUP=/absolute/controlled/backup-file.tar
```

Bu disposable local backup/restore production backup politikası, object lock,
key recovery veya son 31 günlük production restore kanıtı değildir. Production
prosedürü [backup/restore runbook'undadır](../runbooks/backup-restore.md).

## 10. Destructive işlemler

Local volume'ları silmek geri alınamaz:

```sh
make reset-local CONFIRM=local-only PROFILE=core
```

Bu komut yalnız bu projenin named local volume'larını siler; generated secrets
kalır. Volume ve tüm local secret'ları birlikte değiştirmek daha güçlü ve yine
geri alınamaz işlemdir:

```sh
make rotate-local-secrets CONFIRM=rotate-local-only PROFILE=core
```

İkinci işlem önce secret'ları quarantine eder, replacement doğrulanamazsa
eskisini geri yükler; başarılı olursa eski local secret dosyalarını kaldırır.
Her iki confirmation da yalnız hedef/scope açıkça incelendikten sonra girilir.
Raw `docker volume rm`, broad glob veya repo dışı volume silme kullanmayın.

## 11. Local ve production farkı

| Konu | Local/CI | Production hedefi |
|---|---|---|
| Site | tek local `primary`, static epoch | tek writable primary + web=1/pasif gateway=1 fenced warm standby; diğerleri zero-replica |
| Gönderim | `REAL_SEND_ENABLED=false` | global/site/route/tenant/canary/fencing kapılarının tamamı |
| Provider | `mock` | sertifikalı canlı REST/SMPP route ve CDR reconciliation |
| TR/fiscal | FakeIYS/KEP/ESign/Payment/Invoice/Registry | canlı credential, hukuki karar ve sertifikasyon |
| Network | Exact service/IP/port allowlist ile loopback publish; local bridge masquerading kapalı; SMPP plaintext fixture | HTTPS/TLS/mTLS gereken hatlar, allowlist, production egress gateway/NAT ve gerçek default-deny CNI probe'ları; local kontrol bunların kanıtı değildir |
| Secret | random mode-0600 local dosyalar | external secret manager, Vault/KMS/HSM, iki kişi rotation |
| Veri | sentetik users/tenant/finance/message | onaylı migration/cutover ve KVKK/retention politikası |
| Broker/storage | tek-shard/RF1 fixture, local S3 | RF3/HA bağımlılıklar, object lock/replication |
| Kanıt | focused test ve diagnostic | signed release, sustained load, chaos, restore, DR, pentest, canlı kabul |

Production startup fake adapter, localhost, default secret, wildcard origin,
unknown site role veya eksik dependency ile fail etmelidir. Local `.env` veya
credential dosyasını production'a kopyalamayın.

## 12. Bilinen bloklar ve troubleshooting

Önce `deploy/compose/bin/compose.sh core ps --all` ve ilgili bounded service
logunu inceleyin. Genel yönlendirme:

| Belirti | Güvenli kontrol |
|---|---|
| Secret permission/placeholder hatası | `make prepare-local`; file mode'u düzeltmeden içeriği paylaşmayın |
| Migration checksum drift | `make migrate-status`; applied dosyayı değiştirmeyin |
| Control/message API readiness yok | Reviewer-blocked 025 `_v2` auth runtime surface eksikse beklenen fail-closed; geniş grant/elle seed eklemeyin |
| Auth login yok | db/auth health, one-shot `local-auth-user-runner`; service-role basmayın |
| Platform ops 403 | Beklenen reviewer-blocked platform membership durumunu doğrulayın |
| OTP 503 | Reviewer-blocked 053 store/RPC/grant yoksa beklenen fail-closed |
| Million expansion unavailable | Reviewer-blocked 054 persistence/worker/topic wiring yoksa beklenen fail-closed |
| Encrypted custom segment unavailable | Migration-free blind-index domain/golden vardır; reviewer-blocked 055 persistence/RPC/RLS/grant yokken beklenen fail-closed; client-side bypass yapmayın |
| Recurrence/drip unavailable | Domain slice vardır; one-shot scheduler/snapshot şemasıyla runnable değildir, reviewer-blocked 056 occurrence/run ve per-occurrence dispatch persistence'ını bekleyin |
| Webhook create/rotate yok | Secret-store portu yok; yalnız list/disable yüzeyi var |

022/025, 053, 054, 055, 056 veya platform membership'i “local çalışsın” diye
migration/grant/seed ile eklemeyin; açık reviewer onayı gerekir. Canlı şirket/BTK,
provider/IYS/KEP/e-imza/payment/invoice, tax/KVKK, DNS/NOC, Vault/KMS, pentest,
load/DR/restore kapıları dışarıdan tamamlanmalıdır.

Bu prosedürün temiz host üzerinde kim tarafından, hangi revision'da ve hangi
sonuçla çalıştırıldığını kaydetmek için
[release/devir `NOT_RUN` şablonunu](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
kopyalayın. Ham evidence ve reviewer olmadan status'u PASS yapmayın.
