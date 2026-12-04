# Rapor ve WORM arşiv worker kesintisi

## Amaç ve değişmezler

Bu prosedür `WORKER_MODE=report` ve `WORKER_MODE=archive` readiness, lease veya
nesne depolama alarmları içindir. PostgreSQL kaynak gerçektir; ClickHouse yeniden
oluşturulabilir projeksiyondur. Export/artifact başarısı, ilgili PostgreSQL RPC
terminal transaction'ı dönmeden duyurulmaz. Archive için güncel deployment
epoch, `async_enabled` site, 30 dakika SLA, tenant hash-chain, COMPLIANCE Object
Lock, version token, legal hold ve retention kanıtı birlikte zorunludur.

## Salt-okunur teşhis

1. Aktif site/epoch ve worker readiness'i doğrula; warm standby üzerinde worker
   açmaya çalışma.
2. `reporting.export_jobs` ve `audit.archive_jobs` sayaçlarını status, en eski
   `requested_at`, `claim_expires_at` ve `attempt_count` bazında incele. Tenant
   kimliği/loglarda dışa aktarılmaz; yalnız yetkili aggregate metrik kullanılır.
3. S3 health, audit-evidence bucket versioning/Object Lock, KMS sealer, token
   issuer ve ClickHouse readiness sonuçlarını ayrı kontrol et. Credential,
   signed URL, object key ve audit metadata için loglama yapma.
4. Outbox'ta `exports.completed.v1` ve `audit.evidence.archived.v1` gecikmesini
   terminal job sayısıyla karşılaştır. ClickHouse geriliği PostgreSQL job'u
   elle tamamlamak için gerekçe değildir.

## Kontrollü toparlama

- Geçici bağımlılık kesintisinde worker'ı non-ready bırak; lease süresi dolunca
  aynı snapshot/insert ID replay edilir. Job satırını veya immutable receipt'i
  doğrudan güncelleme.
- Archive SLA 25 dakikaya yaklaşırsa olay komutanı ve uyum sorumlusunu eskale
  et. Epoch veya WORM/KMS portu doğrulanmadan retry'ı zorlamayın.
- Kötü/PII içeren report kolonunda job güvenli hata koduyla fail olur. Allowlist'i
  olay sırasında genişletmeyin; veri sınıflandırma incelemesi ve normal release
  gerekir.
- Object Lock olmadan oluşturulmuş eski yerel `audit-evidence` bucket'ı yerinde
  “düzeltilmiş” sayılmaz. Yalnız local fixture verisi için onaylı sıfırlama ve
  `object-store-init` ile yeniden oluşturma gerekir.

## Doğrulama ve rollback

Toparlanma; readiness yeşil, lease kuyruğu düşüyor, aynı export insert ID'si
tek receipt üretiyor, manifest sequence kesintisiz ve outbox event sayısı
terminal job sayısıyla tutarlı olduğunda tamamdır. Release rollback'i immutable
object/manifest/receipt silmez. Yeni retention/vergi/hukuki karar bu runbook ile
onaylanmaz; karar kaydı olmadan varsayılan değiştirilmez.
