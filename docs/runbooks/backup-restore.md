# Backup ve restore

## Amaç

Backup tazeliğini doğrulamak ve izole restore ile checksum, RLS, ledger, outbox ve uygulama smoke kanıtı üretmek.

## Ön koşullar ve güvenlik riski

Restore hedefi production ile ağ/credential açısından izoledir. Backup overwrite edilmez; manifest ve hash doğrulanmadan açılmaz.

## Salt okunur teşhis

Son full/incremental/WAL backup zamanı, hash, encryption key version, retention/object-lock ve önceki restore sonucu incelenir.

## Değişiklik

İmzalı manifestteki sürümlerle izole restore çalıştır; WAL’i hedef zamana uygula. Migration ekleme veya seed ile eksik veriyi maskeleme.

## Doğrulama ve rollback

Checksum, migration/RLS manifesti, tenant izolasyonu, ledger projection, outbox replay ve API smoke geçmelidir. Restore doğrulanmazsa hedef ortamı imha etmeden erişimi kapat ve evidence’i koru; başka backup zinciriyle yeni izole deneme aç.

## Eskalasyon ve olay sonrası

24 saatten eski backup P2; 31 günden eski restore kanıtı release blocker’dır. Ölçülen RPO/RTO ve başarısız nesne listesi kaydedilir.
