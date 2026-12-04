# Phase 2 web contract

`api-client.ts`, pinned bir offline OpenAPI TypeScript generator henüz repoda
olmadığı için `contracts/openapi/public-v1.yaml` dosyasının elle tutulan dar
izdüşümüdür. İstemci:

- tenant kimliğini yalnız yetkilendirilmiş shell context'inden `X-Tenant-ID`
  başlığına taşır; body veya path içine yazmaz,
- browser'a service-role/API key/secret almaz,
- BFF session mutation'ında bellek içi CSRF context yoksa isteği göndermeden
  kapalı kalır,
- mutation'lara idempotency anahtarı ekler,
- yanıt boyutunu ve JSON içerik tipini sınırlar,
- API hata ayrıntısını veya PII'yi console'a yazmaz.

`createAppRouter` ve `AppShell`, auth katmanının yetkilendirdiği `TenantSession`
ile authenticated `fetcher` portunu kabul eder. Bu feature bearer/session
credential değerini okumaz veya saklamaz. BFF cookie oturumunda auth shell,
reveal-once CSRF tokenını yalnız bellekte tutup session ile iletmelidir. Bu
context yoksa mutation butonları kapalıdır ve istemci `csrf_context_missing`
ile fail-closed davranır; token local/session storage'dan geri kazanılmaz.

Generator eklendiğinde çıktının aynı saldırı testlerinden geçmesi ve bu dosyanın
yerine reproducible şekilde üretilmesi gerekir.
