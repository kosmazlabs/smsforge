# Obje deposu kesintisi

## Amaç

Upload, malware scan, evidence ve export obje deposu kesintisini eksik/tehlikeli içeriği kullanılabilir yapmadan yönetmek.

## Ön koşullar ve güvenlik riski

Scan edilmemiş obje `available` olmaz. WORM/object-lock ve encryption kapatılamaz; signed URL tenant scope’u gevşetilemez.

## Salt okunur teşhis

Bucket/region, object replication, KMS, multipart, ClamAV, pending scan yaşı ve signed-URL hata sınıfı incelenir. DB lifecycle state ile object metadata hash’i karşılaştırılır.

## Değişiklik

Yeni upload/export kabulünü kontrollü durdur; pending işleri kalıcı durumda bırak. Servis döndüğünde hash/idempotency ile scan ve replication kuyruğunu kademeli aç.

## Doğrulama ve rollback

Cross-tenant URL testi, malware fixture reddi, temiz fixture availability ve WORM mutation reddi geçmelidir. Yanlış available state varsa erişimi kapat ve forward-fix uygula.

## Eskalasyon ve olay sonrası

Kritik evidence SLA tehdidi P2, veri ifşası P0’dır. Etkilenen object token sayısı, RPO ve provider/KMS olay numarası kaydedilir.
