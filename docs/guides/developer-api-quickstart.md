# Geliştirici API quickstart

**Belge durumu:** sözleşme-temelli quickstart; temiz geliştirici doğrulaması
`NOT_RUN`

**Makinece yetkili kaynak:** [OpenAPI 3.1](../../contracts/openapi/public-v1.yaml)

**İlgili sözleşmeler:** [canonical hatalar](../contracts/canonical-errors.md),
[webhook](../contracts/webhooks.md),
[AsyncAPI](../../contracts/asyncapi/platform-events-v1.yaml),
[tenant SMPP](../../internal/smpp/README.md)

Bu belgedeki placeholder'lar secret veya kişisel veri değildir. `<...>` ile
gösterilen değerleri yalnız yetkili test/production secret store ve sentetik/
allowlisted test verisiyle değiştirin. Request, shell history, CI log veya kanıt
dokümanına bearer, API key, cookie, CSRF, webhook/SMPP secret, tam MSISDN ya da
mesaj body koymayın.

## 1. Base URL ve ortam

| Ortam | Base URL | Sınır |
|---|---|---|
| Yerel Compose | `http://api.sms.localhost:8080` | Loopback, fake entegrasyon, `REAL_SEND_ENABLED=false` |
| OpenAPI direct local | `http://localhost:8081` | Contract'taki fake-only development server |
| Production | kurumun onaylı `https://` API origin'i | DNS/TLS, allowlist, WAF/egress ve release incelemesi gerekir |

Yerel stack ve mode-0600 credential prosedürü için
[yerel kurulum kılavuzunu](local-install-and-validation.md) izleyin. Local
başarı canlı sağlayıcı/İYS/KEP/e-imza/ödeme/fatura kanıtı değildir.

## 2. Authentication seçenekleri

OpenAPI üç credential kabul eder; endpoint'in kendi `security` alanı daha dar
bir küme belirleyebilir.

Bu snapshot'ta PostgreSQL auth runtime verification, BFF session, API key ve
aktif membership için reviewer-blocked 025'te beklenen `_v2` RPC/grant
yüzeylerinin tamamını zorunlu kılar. 025 mevcut migration dizisinde olmadığı ve
bu doğrulama control/message API readiness sırasında çalıştığı için aşağıdaki
auth örnekleri mevcut snapshot'ta `BLOCKED/NOT_RUN` hedef prosedürleridir; eksik
yüzeyi geniş grant veya geçici seed ile aşmayın.

### 2.1 Tenant API key

Header:

```http
X-API-Key: <SECRET_FROM_APPROVED_STORE>
```

Key tenant-scoped server kaydından scope, CIDR, expiry ve revocation ile
doğrulanır. `X-Tenant-ID` verilmezse tenant key kaydından türetilir; verilirse
aynı kayda eşleşmek zorundadır ve scope'u değiştiremez.

Mevcut developer create contract'ı yalnız `tenant.read` ve `message.read`
scope'larını kabul eder. `message.send` API key'e verilmez. Onaylı 025
uygulandıktan, migration integrity geçtikten ve iki API readiness doğrulandıktan
sonra yerel seed key'i `/v1/me` ve `/v1/messages` gibi izinli read
endpoint'lerinde kullanılabilir; POST mesaj gönderimi için kullanmayın.

Bu önkoşullar sağlandığında yerel key'i process argümanına veya stdout'a
koymadan PII-siz bir read yapmak için aşağıdaki kalıp kullanılabilir. Mevcut
snapshot'ta komutu başarı kanıtı saymayın ve `set -x` açmayın:

```sh
set -eu
umask 077
credential_path="$(make --no-print-directory local-credentials-path)"
curl_config="$(mktemp /tmp/sms-api-curl.XXXXXX)"
cleanup() {
  : >"$curl_config"
  rm -f "$curl_config"
}
trap cleanup EXIT HUP INT TERM
awk -F= '$1 == "LOCAL_DEMO_API_KEY" {
  printf "header = \"X-API-Key: %s\"\n", $2
}' "$credential_path" >"$curl_config"
chmod 600 "$curl_config"
curl --fail-with-body --silent --show-error \
  --config "$curl_config" \
  --header 'Accept: application/json' \
  'http://api.sms.localhost:8080/v1/me'
```

Config dosyası bir authentication secret içerir; cleanup tamamlanmadan shell'i
terk etmeyin. Kurumsal istemcide aynı işi process argv/env yerine approved
secret resolver ve redacted HTTP logging ile yapın.

### 2.2 Bearer JWT

Supabase-issued user JWT şu header ile gönderilir:

```http
Authorization: Bearer <SHORT_LIVED_SUPABASE_ACCESS_TOKEN>
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
```

Sunucu JWT'yi JWKS ile doğrular; tenant claim'ine güvenmez ve güncel aktif
membership'i tekrar okur. Browser uygulaması bearer'ı kalıcı application state
veya local/session storage içinde tutmamalı; BFF exchange'e geçmelidir.

### 2.3 Browser BFF session

Wire contract ve hermetic test mevcut olsa da gerçek PostgreSQL adapter
`iam.control_bff_session_*_v2` RPC/grant yüzeyini ister. Reviewer-blocked 025
migration onaylanıp uygulanmadan Compose BFF exchange/refresh/logout akışı
fail-closed kalır. Aşağıdaki örnek hedef sözleşmedir; hermetic
`make test-e2e` sonucu gerçek database kabulü değildir.

BFF akışının wire sırası:

```http
POST /v1/auth/session/exchange
Authorization: Bearer <VERIFIED_SUPABASE_ACCESS_TOKEN>
Origin: <EXACT_CONFIGURED_BROWSER_ORIGIN>
```

Başarılı `201` yanıtı Secure/HttpOnly/SameSite=Strict
`__Host-sms_session` cookie'si ayarlar ve JSON'da `csrf_token` değerini yalnız
bir kez döndürür. CSRF değeri yalnız uygulama belleğinde tutulur. Mutation:

```http
Cookie: __Host-sms_session=<HTTP_ONLY_VALUE_MANAGED_BY_BROWSER>
Origin: <EXACT_CONFIGURED_BROWSER_ORIGIN>
X-CSRF-Token: <REVEAL_ONCE_SESSION_VALUE>
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <OPAQUE_16_TO_128_CHARACTERS>
```

Reload sonrası CSRF kayıpsa `POST /v1/auth/session/refresh`, exact origin ve
mevcut cookie ile eski session'ı atomik revoke eder, yeni cookie/CSRF üretir.
Logout `POST /v1/auth/session/logout` için cookie + exact origin + CSRF gerekir.
Wildcard/null/lookalike origin reddedilir.

## 3. API key oluşturma ve revoke

Key yönetimi API key ile değil, yetkili bearer/BFF user session ile yapılır.
Create endpoint'i `iam.api_key.manage` ve taze `api_key.manage` step-up ister:

```http
POST /v1/developer/api-keys
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <NEW_KEY>
Content-Type: application/json
```

```json
{
  "service_account_id": "<AUTHORIZED_SERVICE_ACCOUNT_UUID>",
  "scopes": ["tenant.read", "message.read"],
  "ip_allowlist": ["192.0.2.10/32"],
  "expires_at": "<RFC3339_WITHIN_90_DAYS>"
}
```

`192.0.2.0/24` dokümantasyon için ayrılmış TEST-NET'tir; production'da gerçek,
dar kaynak CIDR kullanın. `0.0.0.0/0` ve `::/0` yasaktır. Başarılı `201`
yanıtında `X-Secret-Reveal: once` vardır ve `secret` yalnız bu yanıtta görünür.
Response'u loglamayın; secret'ı doğrudan approved secret store'a yazın. Aynı
isteğin retry'ı yeni plaintext döndürmez.

Revoke:

```http
POST /v1/developer/api-keys/<API_KEY_UUID>/revoke
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <NEW_KEY>
Content-Type: application/json

{"confirmation":"ANAHTARI İPTAL ET"}
```

Metadata read endpoint'i hash/plaintext döndürmez:

```http
GET /v1/developer/api-keys
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
```

## 4. Idempotency ve güvenli mesaj kabulü

`POST /v1/messages` en fazla 1.000 recipient kabul eder ve
`Idempotency-Key` zorunludur. Key 16–128 karakter, opaque ve
`[A-Za-z0-9._:-]` kümesindedir.

```sh
openssl rand -hex 16
```

Üretilen key authentication secret değildir fakat request body ile birlikte
logical operation kimliğidir; istemci state'inde aynı işlem tamamlanana kadar
saklayın. Retry kuralı:

- aynı tenant + principal + key + canonical request hash → ilk semantic yanıt;
- aynı key + farklı canonical request → `409 idempotency_conflict`;
- timeout/429/503 sonrası aynı logical mutation → aynı key ve aynı body;
- kullanıcı yeni bir iş başlattıysa → yeni key.

PII/secret içermeyen placeholder request:

```http
POST /v1/messages
Authorization: Bearer <AUTHORIZED_USER_ACCESS_TOKEN>
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <NEW_OR_REUSED_FOR_EXACT_RETRY>
Content-Type: application/json
```

Browser istemcisi bearer header yerine Bölüm 2.3'teki HttpOnly BFF cookie,
exact `Origin` ve `X-CSRF-Token` üçlüsünü kullanır; cookie değerini JavaScript
veya bu örneğe kopyalamaz.

```json
{
  "brand_id": "<AUTHORIZED_BRAND_UUID>",
  "header_id": "<APPROVED_HEADER_UUID>",
  "message_class": "commercial",
  "body": "<NON_SENSITIVE_TEST_BODY_NOT_FOR_LOGS>",
  "recipients": [
    {"msisdn": "<ALLOWLISTED_TEST_E164>", "external_id": null, "variables": {}}
  ],
  "send_at": null,
  "duplicate_policy": "prefer_no_duplicate"
}
```

Placeholder'ları bir kanıt dokümanında gerçek değerlerle değiştirmeyin.
Request dosyası gerekiyorsa mode `0600`, bounded ve kısa ömürlü tutun.

HTTP `202`, en az bir logical message ve transactional outbox kaydının commit
edildiğini söyler; provider kabulü veya delivery değildir. `accepted_count`,
`rejected_count` ve her `items[]` sonucu ayrı değerlendirilir. Fonlanabilir
geçerli subset'in tamamı rezerve edilemiyorsa `402 insufficient_balance` ile
hiçbiri kabul edilmez.

`message_class` client yetkisi değildir. Genel `/v1/messages` mevcut server
composition'da commercial workflow'dur. OTP yalnız `/v1/otp/send` ve
`/v1/otp/verify` ile, transactional yalnız doğrulanmış server-owned amaç/şablon
deliliyle elde edilebilir. Requested class'ı değiştirerek compliance/OTP
kapısını aşmaya çalışmayın.

## 5. Cursor pagination

Liste endpoint'leri keyset pagination kullanır:

```http
GET /v1/messages?limit=50&state=ACCEPTED
X-API-Key: <TENANT_SCOPED_READ_KEY>
```

Response PII-siz `items` ve varsa `next_cursor` içerir. Sonraki sayfa:

```http
GET /v1/messages?limit=50&state=ACCEPTED&cursor=<OPAQUE_NEXT_CURSOR>
X-API-Key: <SAME_TENANT_SCOPED_READ_KEY>
```

Kurallar:

- `limit` varsayılan 50, en fazla 200'dür.
- Cursor 65–512 karakterlik HMAC-authenticated opaque değerdir; decode,
  düzenleme veya client üretimi yapılmaz.
- Cursor'ı başka tenant, endpoint, filtre veya sıralama bağlamında kullanmayın.
- `invalid_cursor`/`invalid_pagination` durumunda ilk sayfadan yeniden başlayın;
  cursor doğrulamasını devre dışı bırakmayın.
- Sayfalar arasında yeni kayıt oluşabileceği için client `items` kimliğine göre
  idempotent işlemeli; offset varsaymamalıdır.

Yerel mode-0600 curl config'i hazırken PII-siz liste örneği:

```sh
curl --fail-with-body --silent --show-error \
  --config "$curl_config" \
  --get --data-urlencode 'limit=50' \
  'http://api.sms.localhost:8080/v1/messages'
```

## 6. Webhook

### 6.1 Yönetim yüzeyi

Mevcut developer endpoint'leri:

```text
GET  /v1/developer/webhooks
POST /v1/developer/webhooks/{webhook_id}/disable
```

Liste endpoint'i verified/disabled durumunu, subscribed event'leri ve
`pending`, `in_flight`, `succeeded`, `dlq`, `endpoint_disabled` sayaçlarını
döndürür; `secret_ref` veya plaintext secret dönmez. Disable taze
`webhook.manage` step-up, idempotency key ve şu body'yi ister:

```json
{"reason_code":"receiver_retired"}
```

Webhook create ve secret rotation bu release'te production secret-store portu
olmadığı için yoktur. DB'ye endpoint/secret ekleyerek veya UI'da başarı
simüle ederek aşmayın.

### 6.2 Receiver doğrulaması

Platform şu header'ları gönderir:

```http
X-Webhook-Id: <EVENT_UUID>
X-Webhook-Timestamp: <UNIX_SECONDS>
X-Webhook-Signature: v1=<LOWERCASE_HEX_HMAC_SHA256>
```

İmzalanan byte dizisi JSON parse/serialize edilmiş veri değil, tam olarak:

```text
decimal_unix_timestamp + "." + raw_request_body
```

Receiver sırası:

1. Raw body'yi bounded okuyun; doğrulamadan parse etmeyin.
2. Timestamp'in mutlak farkını en fazla beş dakika kabul edin.
3. Secret store'daki doğru endpoint key version ile HMAC-SHA256 hesaplayın.
4. `v1=` değerini constant-time karşılaştırın.
5. `X-Webhook-Id` değerini business effect'ten önce durable/idempotent kaydedin.
6. Sonra JSON schema/API version ve event type allowlist'ini doğrulayın.
7. İş etkisi commit olduktan sonra `2xx` dönün.

Webhook at-least-once'tır; tekrar ve manual replay aynı event ID/semantiği
korur. `410 Gone` endpoint'i disable eder. Redirect izlenmez. Receiver request
ve response loglarına body, full destination, secret veya raw header seti
koymayın. Canonical envelope ve event listesi
[webhook sözleşmesindedir](../contracts/webhooks.md).

## 7. Canonical hata ve retry

Hata envelope'u:

```json
{
  "code": "<CANONICAL_CODE>",
  "message": "<LOCALIZED_SAFE_MESSAGE>",
  "request_id": "<UUID>",
  "retryable": false,
  "details": {}
}
```

Client yalnız `error.code` üzerinden dallanır; insan metnine bağlı logic yazmaz.
Temel politika:

| HTTP/code | Davranış |
|---|---|
| `400 invalid_request` | Request'i düzelt; retry etme |
| `401 unauthenticated` | Credential/session yenile; secret loglama |
| `403 permission_denied` | Membership/scope kontrol et; tenant spoofing deneme |
| `402 insufficient_balance` | Finansal aksiyon bekle; subset'i sessiz küçültme |
| `409 idempotency_conflict` | Aynı key'e farklı body göndermeyi durdur |
| `422 invalid_msisdn` | İlgili item'ı düzelt; tam değer loglama |
| `429 rate_limited` | `Retry-After` bekle, exact mutation için aynı key kullan |
| `503 iys_unavailable` | Commercial akış fail-closed; onay varsayma |
| `503 no_route_available` | Backoff/operasyon eskalasyonu; provider'a kör retry yok |
| `503 operation_unavailable` | Eksik approved dependency'yi çöz; client fallback ile policy aşma |

`retryable=true` advisory'dir; kör veya sınırsız retry izni değildir. Bounded
exponential backoff, jitter, deadline ve circuit budget uygulayın. Provider
submit retry platform içi attempt state machine'in sorumluluğudur; HTTP client
doğrudan provider'a ikinci gönderim yapmaz.

Tam code/status tablosu için
[canonical hata sözleşmesini](../contracts/canonical-errors.md) okuyun.

## 8. Tenant SMPP quickstart

### 8.1 Credential yönetimi

Önce `GET /v1/developer/catalog` ile yetkili service account, brand ve onaylı
sender header kimliklerini alın. Sonra yetkili bearer/BFF session ve taze
`smpp.credential.manage` step-up ile:

```http
POST /v1/developer/smpp
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <NEW_KEY>
Content-Type: application/json
```

```json
{
  "service_account_id": "<AUTHORIZED_SERVICE_ACCOUNT_UUID>",
  "system_id": "client01",
  "brand_id": "<AUTHORIZED_BRAND_UUID>",
  "ip_allowlist": ["192.0.2.10/32"],
  "allowed_classes": ["commercial"],
  "max_tps": 10,
  "max_binds": 2,
  "window_size": 20,
  "expires_at": "<RFC3339_WITHIN_90_DAYS>",
  "sender_header_ids": ["<APPROVED_HEADER_UUID>"]
}
```

`201` ve `X-Secret-Reveal: once` yanıtındaki generated password'ü doğrudan
secret store'a yazın; log/CI output/ticket'e koymayın. Liste endpoint'i password
ve hash döndürmez. Rotation:

```http
POST /v1/developer/smpp/<SMPP_SYSTEM_UUID>/rotate-password
X-Tenant-ID: <AUTHORIZED_TENANT_UUID>
Idempotency-Key: <NEW_KEY>
Content-Type: application/json

{"confirmation":"SMPP ROTASYONU"}
```

### 8.2 Transport ve protokol

- Local fixture: `127.0.0.1:2775`, yalnız local/CI için açıkça etkin plaintext,
  real sending kapalı.
- Staging/production: sertifika/key ile TLS (en az TLS 1.2); plaintext config
  startup'ta reddedilir.
- Source IP TCP socket'ten alınır. Untrusted `X-Forwarded-For` veya PROXY header
  parse edilmez; load balancer client adresini network katmanında korumalıdır.
- Desteklenen bind: `bind_transmitter`, `bind_transceiver` (SMPP 3.4+).
- Desteklenen submit: GSM 03.38/default veya UCS-2, bounded `message_payload`
  ve `user_message_reference` TLV. UDH concatenation, scheduled delivery ve
  replace-if-present reddedilir.
- `enquire_link`, `unbind`, sequence, in-flight window ve token-bucket TPS
  uygulanır. `deliver_sm` terminal DLR yalnız transceiver bind'e lease/retry/
  deduplication ile verilir.
- `service_type` boş ise conservative commercial; `trx` transactional; `otp`
  OTP talebidir. Bu alan yetki vermez: server consent/header/template/OTP/
  balance/routing politikalarını REST ile aynı şekilde tekrar uygular.

053 OTP DB store/grant onayı yokken SMPP `otp` isteğini commercial/OTP kapısını
aşmak için kullanmayın. REST, browser ve SMPP aynı server-owned policy sonucu
üretmeden production kabulü verilmez.

## 9. Sözleşme ve uygulama doğrulaması

Repo sözleşme doğrulaması:

```sh
make test-contract
make generate
make lint
```

`make generate` çalışma ağacını değiştirebilir; üretilmiş diff'i inceleyin ve
OpenAPI ile implementation drift'ini kapatın. Testi veya şemayı gevşeterek
geçmeyin.

Developer center browser rotaları:

```text
/developers/api-keys
/developers/webhooks
/developers/sandbox
/developers/docs
/developers/smpp
```

API key list/create/revoke, webhook list/disable ve SMPP list/create/rotate
yüzeyleri bulunur. Webhook create/secret rotate yoktur. Temiz kullanıcıyla BFF,
API read, idempotency conflict, cursor, webhook receiver ve SMPP bind/submit/
DLR senaryosu aynı release üzerinde henüz imzalı biçimde çalıştırılmamıştır;
[handover `NOT_RUN` şablonunu](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
kullanın.

## 10. Açık production kapıları

022/025 e-imza/IAM, 053 OTP/customer DB yüzeyi, 054 milyon-expansion runtime ve
platform membership provisioning reviewer onayı olmadan eklenmez. Canlı
provider/IYS/KEP/e-imza/payment/invoice credential ve sertifikasyonları,
KVKK/vergi kararları, DNS/TLS/NOC, pentest, restore/DR ve uzun yük kanıtı da
`EXTERNAL-BLOCKED` durumdadır. Güncel durum
[kabiliyet matrisindedir](../evidence/implementation-capability-matrix.md).
