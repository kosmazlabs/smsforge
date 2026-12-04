# Redis kaybı ve ClickHouse gecikmesi

## Amaç

Cache/limiter veya analitik katman kaybını kalıcı mesaj/finans doğruluğunu bozmadan yönetmek.

## Ön koşullar ve güvenlik riski

Redis ve ClickHouse doğruluk kaynağı değildir. Redis’ten idempotency, ClickHouse’tan ledger/message state geri yazılmaz.

## Salt okunur teşhis

Redis replication/eviction/memory, limiter fallback; ClickHouse ingest/merge/disk ve durable report cursor metrikleri incelenir. PostgreSQL authoritative satır sayılarıyla yalnız aggregate/hash karşılaştırılır.

## Değişiklik

Redis kaybında DB-backed güvenli fallback ve daha sıkı rate limit uygula. ClickHouse gecikmesinde report/export worker’ını yavaşlat, cursor’u koru ve control-plane ağır sorgusunu sınırla.

## Doğrulama ve rollback

Mesaj kabul/idempotency ve ledger değişmezleri geçmeli; analytics cursor replay’i duplicate aggregate üretmemeli. Cache ısındırma sonrası limitler kademeli geri alınır.

## Eskalasyon ve olay sonrası

Control-plane gecikmesi P3/P2; data-plane saturation P1’dir. Eviction/merge kök nedeni ve kapasite sahibi kaydedilir.
