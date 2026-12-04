# Operasyon Runbook Dizini

Bu dizin production-primary ve sıcak-yedek topolojisinin yetkili operasyon prosedürlerini içerir. Bir runbook; amaç ve güvenlik riski, salt-okunur teşhis, kontrollü değişiklik, doğrulama ve rollback, eskalasyon ve olay-sonrası takip içermiyorsa tamamlanmış sayılmaz. Mutasyon adımları yalnızca olay komutanının açık yetkilendirmesiyle ve ilgili kill-switch/fencing koşulları doğrulandıktan sonra uygulanır.

## Mesajlaşma ve sağlayıcı

- [API, outbox ve Redpanda kesintisi](api-outbox-redpanda-outage.md)
- [Sağlayıcı throttling, failover ve SMPP](provider-throttle-failover-smpp.md)
- [Bilinmeyen veya gecikmiş DLR](unknown-delayed-dlr.md)
- [Bilinmeyen event schema major dead-letter](event-schema-dlq.md)
- [İYS kesintisi, toplu RET ve mevzuat durdurması](iys-outage-bulk-ret.md)
- [Webhook retry storm](webhook-retry-storm.md)

## Veri ve altyapı

- [PostgreSQL WAL, disk baskısı ve replikasyon](postgres-wal-disk-pressure.md)
- [Redis kaybı ve ClickHouse gecikmesi](redis-loss-clickhouse-delay.md)
- [Nesne depolama kesintisi](object-storage-outage.md)
- [Rapor ve WORM arşiv worker kesintisi](report-archive-workers.md)
- [Yedekleme ve geri yükleme](backup-restore.md)
- [Sıcak-yedek DR promotion ve failback](phase-8-dr-promotion.md)
- [OpenTelemetry sinyal kaybı ve collector baskısı](telemetry-pipeline.md)

## Güvenlik ve uyum

- [Sertifika, anahtar ve API anahtarı rotasyonu](certificate-key-api-key-rotation.md)
- [Tenant veri sızıntısı ve kötüye kullanım](tenant-data-leak-abuse.md)
- [KVKK talebi ve legal hold](kvkk-request-legal-hold.md)

## Finans ve release

- [Finansal mutabakat](finance-reconciliation.md)
- [Production deployment](phase-8-production-deployment.md)
- [Release rollback](release-rollback.md)
- [Offline kurulum](phase-8-offline-install.md)

Alarm tanımları her olay için sahibini, kullanıcı etkisini, dashboard bağlantısını ve bu dizindeki yetkili runbook yolunu taşır; bu bağlar `make test-deployment` kapısında doğrulanır.
