# PostgreSQL failover, WAL ve disk baskısı

## Amaç

Primary/replica, WAL, connection, lock veya disk sorununu RPO ≤60 saniye ve tek-writer fencing koşuluyla yönetmek.

## Ön koşullar ve güvenlik riski

- Promote işlemi yalnız iki kişi kontrolü, doğrulanmış fence ve DR evidence paketiyle yapılır.
- Disk açmak için WAL, audit, evidence veya backup dosyası elle silinmez.

## Salt okunur teşhis

Replication lag, timeline, archive status, disk/IOPS, long transaction, lock, connection ve son backup/restore kanıtı kaydedilir. Active epoch/site iki bağımsız kaynaktan doğrulanır.

## Değişiklik

Önce kabul/backpressure ve rapor/export yükünü sınırla. Primary kaybında [DR promotion runbook’unu](phase-8-dr-promotion.md) uygula; eski primary fence edilmeden promote etme. Disk baskısında onaylı kapasite genişletme/retention job düzeltmesi kullan.

## Doğrulama ve rollback

Tek writable primary, lag <30 saniye, migration/RLS checksum, ledger ve outbox smoke doğrulanır. Eski primary doğrudan geri açılmaz; re-seed/resync sonrası planlı switchover gerekir.

## Eskalasyon ve olay sonrası

RPO tehdidi/primary kaybı P1, split-brain P0’dır. Ölçülen RPO/RTO, timeline ve kapasite aksiyonu kaydedilir.
