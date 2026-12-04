# Bilinmeyen event schema major dead-letter

## Amaç ve güvenlik sınırı

Bu runbook `SMSPlatformUnknownSchemaMajorDeadLetter` alarmını ve
`consumer=provider_dispatch`, `failure_class=unknown_schema_major` serisini
ele alır. Alarm, provider dispatch consumer doğrulanmış bir envelope içinde
desteklemediği schema major gördüğünde, özgün event tenant-scope dead-letter
deposuna kalıcı yazıldıktan sonra ve broker ACK verilmeden hemen önce üretilir.
Bu sonuç mesajın provider tarafına gönderildiğini göstermez; mesaj karantinadadır.

Metric yalnız kapalı `consumer` ve `failure_class` boyutlarını taşır. Tenant,
event, message, schema version ve payload telemetry içine girmez. Dashboard veya
alarmdan etkilenen tenant ya da payload çıkarsamaya çalışma. Dead-letter
payload değerini genel loga, ticket kaydına veya sorgu çıktısına kopyalama.

## Ön koşullar ve risk

- Olay komutanı, messaging on-call ve event-contract sahibi atanır.
- İnceleme yalnız `platform.dlq.read` yetkili, tenant-scope ve denetlenen kontrol
  yüzeyiyle yapılır; doğrudan geniş tablo dump işlemi kullanılmaz.
- Dead-letter replay ayrı `platform.dlq.replay` yetkisi ve kontrollü değişiklik
  onayı gerektirir. Bilinmeyen schema değerini mevcut consumer üzerine körlemesine
  replay etmek aynı karantinayı tekrarlar veya yanlış provider etkisi yaratır.
- Site/epoch, provider route veya kill-switch bu alarm nedeniyle otomatik
  değiştirilmez.

## Salt okunur teşhis

1. Message Pipeline dashboard üzerinde alarm başlangıç zamanını ve yalnız
   `provider_dispatch/unknown_schema_major` sayımını doğrula.
2. Prometheus üzerinde aşağıdaki düşük-cardinality sorguyu çalıştır; tenant veya
   event etiketi ekleme:

   ```promql
   sum(increase(sms_event_dead_letter_total{consumer="provider_dispatch",failure_class="unknown_schema_major"}[15m]))
   ```

3. Yetkili DLQ kontrol yüzeyinde yalnız payloadsız metadata ile consumer,
   event type, schema version, failure class, ilk/son hata zamanı ve attempt
   sayısını tenant scope içinde sayısal olarak incele.
4. Producer release digest değeri ile consumer release digest değerini ve
   `docs/contracts/event-contracts.md` uyumluluk tablosunu karşılaştır. Yeni
   major değerinin producer tarafından erken yayınlanıp yayınlanmadığını doğrula.
5. `sms_provider_submit_total` ve provider kayıtlarında aynı karantina için yeni
   submit olmadığını doğrula. Kimlikleri dashboard etiketi yapma.

## Kontrollü müdahale

1. Uyumsuz producer yeni major yayınlıyorsa ilgili producer rollout işlemini
   durdur; onaylı önceki immutable digest üzerine release rollback runbook ile dön.
2. Yeni major kasıtlıysa consumer desteğini contract fixture, backward/forward
   compatibility testi ve canary ile ayrı release olarak hazırla. Bilinmeyen
   alanları sessizce yok sayan geçici decoder ekleme.
3. Consumer desteği production ortamında doğrulanmadan replay açma. Hazır
   olduğunda iki-person yetkili, tenant-scope, sınırlı batch ve sabit dead-letter
   kimliği ile audited replay önerisi oluştur; ilk batch provider etkisinden önce
   reconciliation kontrolünden geçmelidir.

## Doğrulama ve rollback

- Kontrollü yeni event desteklenen path üzerinde işlenmeli; dead-letter counter
  yeni artış göstermemeli ve provider submit en fazla bir kez oluşmalıdır.
- Replay batch içinde başarılı, tekrar-karantina ve provider sonucu sayıları
  mutabık olmalıdır. Unknown veya duplicate-risk görülürse replay işlemini durdur,
  route değerini otomatik değiştirme ve provider reconciliation başlat.
- Consumer release yeni invalid/poison oranı üretiyorsa immutable önceki digest
  değerine dön; dead-letter kayıtlarını silme veya zamanlarını değiştirme.

## Eskalasyon ve olay sonrası

Tek event P2 contract olayıdır; büyüyen batch mesaj gecikmesi nedeniyle P1,
provider etkisi veya duplicate-risk kanıtı P0 olarak yükseltilir. Olay kaydı
yalnız sayım, zaman aralığı, event type/schema major, release digest değerleri,
onay kimliği ve replay sonuç özetini içerir. Payload, MSISDN, tenant/event/message
kimliği ve credential kaydedilmez. Kök neden sonrası producer/consumer contract
gate, canary kanıtı ve kalıcı producer metriği/dashboard bağlantısı güncellenir.
