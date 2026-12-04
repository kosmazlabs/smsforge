# OpenTelemetry sinyal kaybı ve collector baskısı

## Amaç ve güvenlik sınırı

Bu runbook uygulama süreçlerinden OTLP/HTTP ile çıkan metric ve trace
sinyallerinin OpenTelemetry Collector, Prometheus ve Tempo yolunda kaybolmasını,
gecikmesini veya cardinality baskısı üretmesini teşhis eder. Telemetry kesintisi
mesaj gönderme yetkisi vermez, warm-standby aktivasyonu gerektirmez ve provider
attempt replay gerekçesi değildir. Provider sonucu `unknown` ise telemetry
durumundan bağımsız olarak reconciliation uygulanır.

Uygulama sinyalleri mesaj gövdesi, MSISDN, tenant kimliği, idempotency anahtarı,
request URL/query, authorization/cookie header'ı, uzak adres, user-agent veya ham
adapter hata metni taşımaz. HTTP route değeri yalnız geliştiricinin kayıtlı route
şablonudur; eşleşmeyen ya da güvenli karakter setini aşan değer `unmatched` olur.
W3C baggage ve tracestate taşınmaz. Uygulama logları collector'a gönderilmez;
yalnız stdout JSON loglarında `trace_id` ve `span_id` korelasyonu bulunur.

## Gerçek sinyal sözleşmesi

OTLP adları collector'ın Prometheus exporter'ında nokta yerine alt çizgi ve
counter'larda `_total` ile yayınlanır. Histogramların `s` birimi `_seconds`
üretir.

| Gerçek olay | OTLP metric | Prometheus serisi | Kapalı boyutlar |
|---|---|---|---|
| Süreç readiness geçişi | `sms.service.ready` | `sms_service_ready` | `service` |
| Tamamlanan HTTP isteği | `sms.http.requests` | `sms_http_requests_total` | `http.request.method`, `http.route`, `status_class` |
| HTTP süresi | `sms.http.request.duration` | `sms_http_request_duration_seconds` | aynı |
| REST/SMPP kabul denemesi | `sms.message.acceptance` | `sms_message_acceptance_total` | `transport`, `result`, `replay` |
| Kabul yanıtındaki alıcı (`replay` ayrımıyla) | `sms.messages.accepted` / `sms.messages.rejected` | `sms_messages_accepted_total` / `sms_messages_rejected_total` | aynı |
| Durable stage kararı | `sms.pipeline.events` | `sms_pipeline_events_total` | `stage`, `result` |
| Yalnız ilk kez uygulanmış segment | `sms.segments.processed` | `sms_segments_processed_total` | `stage` |
| Gerçek provider I/O sonucu | `sms.provider.submit` | `sms_provider_submit_total` | `provider_id`, `result` |
| Belirsiz provider sonucu | `sms.provider.duplicate_risk` | `sms_provider_duplicate_risk_total` | `provider_id` |
| Durable bilinmeyen-major karantinası | `sms.event.dead_letter` | `sms_event_dead_letter_total` | `consumer`, `failure_class` |
| Admitted integration-gateway sonucu | `sms.integration.requests` | `sms_integration_requests_total` | `integration`, `result` |
| Immutable release kimliği | `sms.build.info` | `sms_build_info` | `service`, `version`, `image_digest`, `migration_version` |

`provider_id` kullanıcı girdisi değildir; provider-gateway'in tek doğrulanmış
runtime konfigürasyonundan gelir ve güvenli 64 karakter sınırını aşarsa `other`
olur. Transport, sonuç, stage, HTTP method/status class ve replay değerleri kodda
kapalı kümelerdir. Tenant, route, message, attempt ve destination kimlikleri
metric etiketi değildir.

`sms.event.dead_letter` yalnız dead-letter deposu başarılı döndükten sonra ve
broker manual-commit ACK sınırından hemen önce artar. Normal dispatch, malformed
envelope, store hatası ve payload çatışması metriği artırmaz. `consumer` yalnız
`provider_dispatch`, `failure_class` yalnız `unknown_schema_major` değerini
kabul eder; diğer bütün girdiler `other` olur.

`sms.integration.requests`, protokol/auth/body-size admission sınırını geçmiş
her gateway invocation için tam bir kez `success`, `rejected` veya `failure`
sonucu üretir. Timeout, panic ve timeout sonrası geç dönüş tek `failure` olarak
kalır; keyfi integration/result girdileri kapalı fallback'e çevrilir. Bu sayaç
trafik yokken endpoint availability'yi, gerçek IYS/KEP client veya credential
varlığını, hukuki/operatör kabulünü ya da site acceptance'ı kanıtlamaz. Yerel
fake senaryolar yalnız aynı generic observer yolunun davranış testidir.

`deploy/compose/config/prometheus/metric-producers.yaml` envanteri kaynak
kodundaki 16 Go OTel constructor ile birebir doğrulanır. Dashboard 01-03 ve 05 ile beş
loaded alarm producer-backed operational yüzeydir. Dashboard 04 ve 06-11
`planned-non-operational` olarak işaretlidir. Kaynağı olmayan 10 alarm loaded ve
aynı exact status ile non-operational olarak sınıflıdır; operational kanıt
sayılmaz ve tarihsel değişmezlik iddiası yapılmaz. Static doğrulama bu claim sınırını kabul eder; production
`--site-values` doğrulaması bu kurallardan biri kaldığı sürece fail-closed olur.
Bu ayrım alarmı disable etmez ve olmayan metric producer değerini icat etmez.

Trace zinciri geçerli version-00 W3C `traceparent` ile başlar. HTTP server span'ı
route şablonunu kullanır; `/health/live` ve `/health/ready` span/HTTP metriği
üretmez. Kabul span'ı accepted outbox envelope'ına yeni parent değerini yazar.
Compliance, quote, billing ve routing consumer span'ları doğrulanmış envelope
parent'ından başlar ve bir sonraki durable envelope'a kendi parent değerini
yazar. Provider client span'ı yalnız bir gerçek `ProviderAdapter.Submit` çağrısı
çevresindedir; claim replay'i provider metriğini artırmaz.

Resource boyutları `service.name`, Prometheus dashboard uyumluluğu için
`service`, `service.version`, `deployment.environment.name`, `site_id` ve
`site_role` ile sınırlıdır.

## Yerel doğrulama

Observability profili uygulamalara `http://otel-collector:4318`, tam sampling ve
5 saniyelik metric export aralığı verir. Core/full/test profillerinde endpoint
boştur ve exporter kapalıdır.

```sh
deploy/compose/bin/verify-config.sh
deploy/compose/bin/start.sh observability
deploy/compose/bin/compose.sh observability ps
deploy/compose/bin/compose.sh observability logs --tail=200 otel-collector
```

Normal bir authenticated local API isteği veya mesaj kabul smoke'u çalıştır.
Health probe çağrıları bilerek HTTP trafik serisine girmez. Ardından
<http://grafana.sms.localhost:8080> üzerinden:

- Prometheus Explore'da `sms_build_info`, `sms_service_ready` ve
  `sum(rate(sms_http_requests_total[5m])) by (service,status_class)` sorgularını
  doğrula.
- Mesaj smoke'u yapıldıysa `sms_message_acceptance_total` ve
  `sms_pipeline_events_total` değerlerini incele.
- Tempo Explore'da `service.name` ile ara; HTTP -> acceptance -> durable stage ->
  provider zincirinin yalnız gerçekten çalıştırılmış bölümü görünmelidir.
- İlgili uygulamanın stdout logunda aynı `trace_id` değerini ara. Loki'de bu
  logların varlığını bekleme; proje collector config'i bilerek logs pipeline'ı
  kurmaz.

Repository kapıları:

```sh
python3 scripts/phase8_validate_deployment.py
deploy/compose/bin/verify-config.sh
docker run --rm --network none --user 1000:1000 \
  -e GOCACHE=/tmp/go-cache -e GOMODCACHE=/tmp/go-mod-cache \
  -v "$PWD:/workspace" -w /workspace golang:1.26.7-bookworm \
  sh -ec '/usr/local/go/bin/go test -mod=vendor ./internal/platform/telemetry ./internal/platform/app ./internal/messaging/worker ./internal/messaging/pipeline ./internal/providergateway'
```

## Production ön koşulları

- `OTEL_EXPORTER_OTLP_ENDPOINT` sinyal yolu içermeyen HTTPS base URL'dir;
  exporter standart `/v1/traces` ve `/v1/metrics` yollarını kullanır. URL içinde
  credential, query veya fragment bulunamaz. Sistem CA/hostname doğrulaması ve
  en az TLS 1.2 kullanılır.
- `OTEL_TRACES_SAMPLER_ARG` 0 ile 1 arasındadır. Chart varsayılanı parent-based
  yüzde 10 sampling'dir. `OTEL_METRIC_EXPORT_INTERVAL` 1000-300000 milisaniye
  aralığındadır; chart varsayılanı 15000'dir.
- Collector readiness kanıtı, immutable artifact digest'i, config checksum'u,
  port 4318 CIDR'ı ve dış Secret referansı uygulama aktivasyonundan önce
  doğrulanır. SDK exporter bağlantıyı asenkron kurduğu için yalnız Pod
  readiness'i collector erişilebilirlik kanıtı değildir.
- Production endpoint boş veya cleartext ise süreç listener açmadan durur.
  Warm-standby provider-gateway DB-integrity readiness ve operational telemetry
  için exact OTel endpoint'ini kullanır; static web ve sıfır-replica bileşenler
  exporter çalıştırmaz. Bu telemetry yolu business dış yan etkisi açmaz.

## Salt-okunur teşhis

1. Release/site values ve render edilmiş Pod ortamında yalnız endpoint'in host,
   scheme ve portunu; sample ratio ve interval'i doğrula. Secret değerini veya
   tüm environment'ı olay kaydına kopyalama.
2. Collector logunda receiver bind, queue/retry, memory limiter ve Tempo export
   hatalarını zaman aralığıyla incele. Payload/debug exporter etkinleştirme.
3. Prometheus target durumunda `otel-collector:8889` scrape'ini ve
   `sms_build_info` resource boyutlarını kontrol et.
4. Metrics var, trace yoksa sample ratio, parent sampling flag'i ve Tempo
   exporter'ını kontrol et. Trace var, metric yoksa periodic reader aralığı,
   Prometheus exporter ve scrape target'ını kontrol et.
5. Uygulama stdout'unda exporter timeout/hata zamanını ara. Bounded trace queue
   2048, export batch 512 ve export timeout 5 saniyedir; uzun sink kesintisinde
   yeni trace'ler düşebilir fakat iş isteği exporter'a senkron bağlanmaz.
6. `sms_provider_duplicate_risk_total` artışını telemetry arızası sayma. Bu seri
   gerçek belirsiz provider I/O sonucudur ve P0 duplicate-risk prosedürünü
   başlatır.

## Kontrollü müdahale, doğrulama ve rollback

Önce collector/Tempo/Prometheus kapasitesini ve ağ/TLS sorununu kendi bağımsız
operasyon prosedürüyle düzelt. Sinyal baskısında onaylı değişiklikle trace sample
ratio azaltılabilir; metric interval 300 saniyenin üzerine çıkarılamaz. Endpoint'i
production'da boşaltma, TLS doğrulamasını kapatma, raw-path/header enstrümantasyonu
veya debug/log exporter ekleme kabul edilmez.

Düzeltmeden sonra yeni bir kontrollü istek üret; eski bir trace'in sonradan
gelmesini kanıt sayma. Build/readiness, HTTP sonuç ve süre, ilgili business
counter ve Tempo zincirini aynı release/site boyutlarında doğrula. Collector
değişikliği yeni hata ya da drop üretiyorsa immutable önceki config'e dön;
provider, billing veya DR durumunu otomatik değiştirme.

## Eskalasyon ve olay sonrası

Yalnız telemetry kaybı P3/P2 platform olayıdır; kullanıcı trafiği görünmez hale
gelirken eşzamanlı provider bilinmeyen sonucu P0, servis readiness kaybı P1
prosedürünü izler. Olay kaydına secret veya payload koymadan release digest'i,
collector config checksum'u, etkilenen sinyal/zaman aralığı, tahmini drop sayısı,
sampling politikası, doğrulama sorguları ve kalıcı kapasite aksiyonunu ekle.
