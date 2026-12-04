# Faz 6 frontend sözleşmesi

Bu dizin, `TOPLU_SMS_UYGULAMA_PLANI.md` bölüm 11'deki Faz 2'ye ait olmayan
müşteri ve platform ekranlarını route-aware bir katalog üzerinden sunar.
`module-catalog.ts` exhaustive olduğu için route manifestine yeni bir
`operations` rotası eklendiğinde TypeScript derlemesi o rotanın açıklama,
permission, iş akışı ve backend bağımlılığı tanımlanmadan geçmez.

## Güven sınırları

- `ContractClient` path veya HTTP method kabul eden genel bir istemci değildir.
  Yalnız OpenAPI'de bulunan mesaj, admin review, şablon, segment, kampanya ve
  consent/RET operasyonlarını sunar. Tenant kimliği request body/query/form'dan
  değil auth-owned session'dan `X-Tenant-ID` header'ına yazılır.
- Platform oturumu tenant üyelik bootstrap'ını çalıştırmaz. Platform session ve
  varsa seçili tenant, server composition tarafından `createAppRouter`'a
  enjekte edilmelidir. Session yoksa bütün platform modülleri fail-closed olur.
- BFF session mutation'larında CSRF token zorunludur. Idempotent mutation'larda
  16–128 karakterlik key üretilir. Yanıtlar 1 MiB ile sınırlı, redirect kapalı
  ve hata gösterimi PII-safe'tir.
- Browser storage tenant verisi, secret veya kalıcı saved view saklamaz. Saved
  view yalnız geçerli React oturumunda ve URL query state olarak tutulur.
- Sözleşmede endpoint'i olmayan butonlar devre dışıdır. Örnek veri veya başarılı
  işlem simülasyonu yapılmaz.

## Backend bağımlılıkları

Mesaj query/detail, şablon create/version/dört-göz kararı, bounded segment
create/version/estimate, kampanya create/query/snapshot/control ve PII-siz
consent lookup/RET yüzeyleri gerçek OpenAPI uçlarına bağlıdır. Kampanya recipient
snapshot'ını üreten arka plan kontrol işi, şablon arşivleme ve async export için
bu browser yüzeyinde public mutation bulunmaz. Katalogdaki diğer rotalar kendi
sözleşmeli bağımlılıklarını erişilebilir `unavailable` durumuyla açıkça gösterir.

`/ops/overview`, tenant context taşımadan gerçek deployment projection'ını okur
ve yalnız exact beş non-negative sayaçla render olur; outbox sayısı broker lag'i,
`incident.opened` sayısı da halen açık olay sayısı olarak sunulmaz. Audit evidence,
e-imza session, inbound ve team listeleri server-owned opaque cursor'larla
ileri/geri gezinir; abort/stale yanıt, çift navigasyon, self/cycle cursor ve
güvenli retry sınırları istemcide fail-closed test edilir.

Hassas platform işlemleri için ayrıca server-side yeniden doğrulama, süreli
scope, gerekçe, ikinci onay ve append-only audit kanıtı gerekir. Frontend formu
bu alanları gösterir ancak sözleşmeli mutation yokken butonu açmaz.

## Doğrulama

Pinned offline koşu `typecheck`, Vitest ve production build'i birlikte
çalıştırmalıdır. Testler planned/placeholder rota kalmadığını, rol matrisini,
klavye ile URL filtrelemeyi, tenant spoofing reddini, bounded segment AST'sini,
dört-göz/sürüm kilidi akışını, açık RET onayını, CSRF/idempotency header'larını,
response sınırını, PII-safe hatayı ve fail-closed hassas işlem durumunu kapsar.
