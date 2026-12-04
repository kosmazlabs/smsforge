# SMS Platformu Web

Bu paket, `TOPLU_SMS_UYGULAMA_PLANI.md` bölüm 11 için React/TypeScript kontrol
düzlemidir. Route manifesti write-backed, mixed, read-only ve fail-closed
yüzeyleri açıkça ayırır; route render edilmesi faz tamamlanması veya backend
yetkilendirmesi anlamına gelmez. Güncel exact olgunluk ve açık işler için kökteki
`IMPLEMENTATION_STATUS.md` kullanılır.

## Çalıştırma

Gereksinimler root `versions.lock` ile sabitlenen Node `24.19.0` LTS ve pnpm `11.23.0`
sürümleridir. Depo kökünden şu komutlar çalıştırılır:

    corepack enable
    pnpm install --frozen-lockfile
    pnpm --filter @sms-platform/web dev
    pnpm --filter @sms-platform/web test
    pnpm --filter @sms-platform/web build

`pnpm-lock.yaml` kanoniktir; yerel ve CI kurulumu `--frozen-lockfile` kullanır.

## Runtime yapılandırması ve secret sınırı

Uygulama başlangıçta aynı origin üzerindeki `/runtime-config.json` dosyasını `no-store`
ile yükler. Şema sadece şu public alanları kabul eder:

- `environment`
- `apiBaseUrl`
- `supabaseUrl`
- `supabasePublishableKey`

Unknown alanlar, URL içine gömülü kullanıcı bilgileri ve `service_role` anahtarı fail-closed
reddedilir. Production URL'leri HTTPS olmak zorundadır. `VITE_*` değişkenleri browser
bundle'ına gömüldüğü için hiçbir secret bu mekanizmayla verilmemelidir. Supabase
`service_role`, provider, ödeme, SMTP, KEP, İYS veya imzalama anahtarları bu pakete hiçbir
koşulda konmaz.

Deployment sırasında örnek `public/runtime-config.json` dosyası public değerlerle atomik
olarak değiştirilmelidir. Anahtarın publishable/anon olmasının backend tarafında ayrıca
doğrulanması gerekir.

## Route ve yetki modeli

`src/routes/manifest.ts`, planın tüm müşteri ve operasyon rotalarını literal id/path,
hedef rol, scope, görünüm bileşeni ve olgunluk metadata'sı ile tanımlar. `buildRoute`
dinamik parametreleri type-safe ve URL-safe üretir.

`allowedRoles` sadece navigasyon görünürlüğü içindir. Güvenlik sınırı backend endpoint
yetkisi ve PostgreSQL RLS politikalarıdır. Reviewer-approved IAM v2 runtime yüzeyi
yokken gerçek Compose BFF/API authorization akışı fail-closed kalır; hermetic browser
testi bu eksik veritabanı yüzeyinin yerine geçmez.
