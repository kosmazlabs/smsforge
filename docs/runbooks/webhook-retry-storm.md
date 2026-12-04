# Webhook retry fırtınası

## Amaç

Tenant webhook timeout/5xx/replay yükünü ana mesaj pipeline’ını etkilemeden sınırlamak.

## Ön koşullar ve güvenlik riski

- Endpoint secret’ı yalnız projected secret/Vault üzerinden okunur; loglanmaz.
- SSRF allowlist, DNS/IP doğrulaması ve TLS kontrolü gevşetilmez.

## Salt okunur teşhis

Endpoint/tenant token boyutunda pending age, attempt, timeout, response class, DLQ ve egress saturation incelenir. Aynı stable event/outbox kimliğinin kullanıldığı doğrulanır.

## Değişiklik

Endpoint circuit’ini aç, concurrency ve retry hızını düşür, exponential backoff/jitter uygula. Poison payload’ı retry etme; DLQ ve tenant bildirimine taşı.

## Doğrulama ve rollback

Ana pipeline lag’i düşmeli, sağlıklı endpointler etkilenmemeli, stable event ID ile tek business event korunmalıdır. Ayar değişikliği kötüleşirse önceki concurrency’ye dön; circuit’i kanıt olmadan topluca kapatma.

## Eskalasyon ve olay sonrası

Tek tenant P3/P2; platform egress saturation P1’dir. Endpoint sahibini, timeout yüzdesini, retry bütçesini ve kalıcı tenant kotasını kaydet.
