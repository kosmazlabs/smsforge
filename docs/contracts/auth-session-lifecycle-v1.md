# Auth oturumu ve ilk parola kurulumu — F1c

Public HTTP sözleşmesi `contracts/openapi/public-v1.yaml` **1.3.0** sürümüdür;
endpoint öneki `/v1` olarak kalır. 1.2.0 delivery-intent alanları, hata zarfı,
idempotency, tenant seçimi ve security scheme'leri değiştirilmedi. Yeni setup
okuması ve planın F1 Auth güvenlik kapıları eklendi. Bu, eski prototipteki AAL1
iş endpoint'i erişimini devam ettirme sözü değildir: kullanıcı istemcileri MFA
tamamlamalı; otomasyon kendi dar scope'lu servis anahtarını kullanmalıdır.
Public statik inceleme uygulamaya çevrilmedi; canlı istemci geçişi yapılmadı.

## Yetki kaynağı

İmzası, issuer/audience/süre/id alanları doğrulanmış JWT tek başına yeterli
değildir. Her kullanıcı isteği `iam.control_auth_session_state_v1` ile güncel
GoTrue session ID + subject, aktif IAM profil/deployment, Auth ban/deletion,
oturum süresi, parola epoch'u ve MFA faktörünü kontrol eder. BFF de aynı
kontrolden geçer; Auth iptali BFF TTL'sinin bitmesini beklemez. Bu kontrol
önceden tamamlanmış işi geri almaz; yeni yetkilendirme kararını kapatır.

JWT ve DB arasında düşük olan AAL geçerlidir. AAL2, ilgili oturumun kendi
doğrulanmış faktörünü gerektirir. GoTrue faktörü sildiğinde oturumu AAL1'e
düşürürse iş endpoint'leri `403 mfa_required` döner; session satırı tamamen
yoksa `401 unauthorized` döner. DB/JWKS kesintisi başarıya dönüştürülmez.

Yerel uygulama azami Auth oturum yaşını **24 saat** kabul eder; `not_after`
daha erkense o tarih geçerlidir. BFF rotasyonu bu mutlak sınırı uzatmaz.
GoTrue'nun özel inactivity/timebox/single-session ayarlarının tamamının
yeniden uygulanmış olduğu iddia edilmez; dağıtım ayarları bu sözleşmeyle
ayrıca uyumlandırılmalıdır. Tarayıcı GoTrue refresh token'ını saklamaz.

Supabase, güçlü signout doğrulaması için JWT session ID'nin güncel Auth
oturumuyla karşılaştırılmasını ve MFA'nın API/veri katmanında uygulanmasını
önerir: [Auth sessions](https://supabase.com/docs/guides/auth/sessions),
[MFA](https://supabase.com/docs/guides/auth/auth-mfa).

## Setup istisnası ve kullanıcı akışı

`GET /v1/auth/setup` yalnız doğrulanmış Bearer ile çağrılır. Tenant header,
cookie/API key ile kimlik doğrulama, request body ve mutation yoktur. Yanıt
yalnız iki boolean içerir; `Cache-Control: no-store` kullanılır:

```json
{"password_change_required": true, "mfa_required": true}
```

1. Parola doğrudan aynı-origin Supabase `/auth/v1/token` endpoint'ine gider.
2. Setup yanıtı okunur; JWT metadata'sından tenant/rol/yetki türetilmez.
3. İlk parolası değişmesi gereken yeni kullanıcı önce `/auth/v1/user`
   üzerinden parola değiştirir. Parola BFF/API'ye gönderilmez.
4. Zaten doğrulanmış faktörü varsa GoTrue parola değişimi için AAL2 ister;
   önce TOTP challenge/verify, sonra parola değişimi yapılır.
5. Parola değişimi sonrası eski Auth session epoch öncesinde kalır.
   Kullanıcı yeni parolayla tekrar giriş yapar ve MFA'yı tamamlar.
6. AAL2 + tamamlanmış parola kurulumu + aktif tenant veya açık platform
   üyeliği doğrulanınca opaque HttpOnly BFF üretilir. Platform rolü tenant
   üyeliği üretmez; platform admin tenant verisine otomatik erişemez.

Access token, TOTP kurulumu ve CSRF yalnız sekme belleğinde tutulur. İptal
ve yeni giriş generation kontrolü, eski yanıtın bellek durumunu geri
yüklemesini engeller. Sayfa yenilendiğinde yarım giriş yeniden başlatılır.

Normal Auth yanıtları okunurken **256 KiB** ile sınırlanır. Yalnız TOTP
enrollment **1 MiB** kabul eder: sabit GoTrue sürümündeki SVG QR yanıtı testte
yaklaşık 518 KiB çıktı. SVG hiçbir zaman DOM'a konmaz; yalnız secret ve
`otpauth:` URI'nin dar alanları kullanılır. Büyük/bozuk yanıt kapatılır.
[Sabit GoTrue TOTP uygulaması](https://github.com/supabase/auth/blob/v2.189.0/internal/api/mfa.go).

## Yeniden giriş ve çerez

Exact Origin zorunlu `POST /v1/auth/session/exchange`, tarayıcıda kalmış tek
bir eski BFF çerezini yeni Bearer doğrulamasıyla değiştirebilir. Eski çerez
kimlik veya hata halinde alternatif giriş kaynağı olarak kullanılmaz.
Çift çerez, karışık API-key/Bearer veya hatalı JWT reddedilir. Diğer iş
endpoint'lerinde Bearer/BFF credential karışıklığı reddedilmeye devam eder.
Bu işlem diğer cihazlardaki geçerli oturumları otomatik iptal etmez.

## İleri migration ve işletim sınırı

081, gerçek GoTrue migration'larının hazırladığı `auth.sessions` ve
`auth.mfa_factors` olmadan uygulanmaz. Normal Compose migration runner'ı
zaten Auth healthcheck'ini bekler. Yeni uygulama runtime readiness'i 12 dar
IAM RPC'yi kontrol eder; eski DB ile sessiz fallback yapmaz.

`iam.subject_security_state` FORCE-RLS tablosunda yalnız subject, parola
değişim zamanı ve ilk parola gereksinimi bulunur; password/hash/token yoktur.
GoTrue `encrypted_password` değerini gerçekten değiştirdiğinde tetikleyici:

- Epoch'u ileri alır ve ilk parola gereksinimini temizler.
- Aynı subject'in aktif BFF ve e-imza oturumlarını iptal eder; başka subject'e
  dokunmaz. Bağlı API-key gönderim yetkisi de e-imza tekrar kontrolünde kapanır.
- Deployment'lara PII/credential içermeyen sistem audit olayı yazar.

Runtime doğrudan Auth/security-state DML alamaz. Definer parola sütununu
SELECT edemez; sadece trigger'ın OLD/NEW değerlerini karşılaştırır. E-imza
yetkisi yalnız iptal sütunlarıyla sınırlıdır; sertifika/amaç/scope yazarı yoktur.
080 saldırı testi, 081'in bu dar iptal köprüsünü tanıyacak şekilde güncellendi;
e-imza kanıtı üretme veya değiştirme yasağı korunur. Uygulanmış migration
dosyaları değiştirilmedi; eski veri yeniden yazılmadı.

Gerçek ortam geçişinden önce yedek, migration checksum kontrolü ve güvenlik
incelemesi gerekir. Bu dilimde mevcut çalışma DB'sine migration uygulanmadı.
İlk adminin auditli, tek seferlik ve tekrar çalıştırmada değişmeyen kurulumu
**ayrı F1 işi olarak açıktır**. Kabul testinin Admin API/SQL fixture kurulumu
gerçek admin provisioning aracı değildir ve production'da kullanılmaz.

## Tekrar çalıştırma

```sh
# Tüm SQL/RLS/concurrency + ardından gerçek GoTrue/runtime kabulü
RLS_AUTH_E2E=1 bash scripts/test-rls.sh

# Yalnız geliştirme tanılaması: migrations/upgrade/seeds + gerçek Auth
# Tam SQL/concurrency kabulü olarak raporlanmaz.
RLS_AUTH_E2E=only bash scripts/test-rls.sh
```

Runner yeni, ağsız geçici PostgreSQL ve sabit GoTrue imajı kullanır; host
portu açmaz. Uygulama normal `auth/runtime.New`, PostgreSQL pool güvenlik
denetimi, JWT/JWKS ve BFF repository ile çalışır. Admin DB erişimi yalnız
test fixture'ını hazırlar; runtime bağlantısı ayrı ve yalnız `svc_control_api`
üyeliği olan login'dir. Test bitince geçici DB, hesaplar ve sırlar kaldırılır.
Bu API kabulü ile HTTP-fixture Chromium testi ayrı kanıtlardır; birlikte
gerçek tarayıcı + normal Control API + Auth kabulü yerine geçmezler.
