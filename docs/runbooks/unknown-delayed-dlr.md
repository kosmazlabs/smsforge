# Bilinmeyen veya gecikmiş DLR

## Amaç

Eşleşmeyen, tekrarlanan, sırasız veya gecikmiş DLR’leri mesaj ve finans durumunu yanlış ilerletmeden işlemek.

## Ön koşullar ve güvenlik riski

- Ham callback yalnız şifreli evidence referansından incelenir; plaintext dışarı alınmaz.
- Operator/provider message ID normalizasyon kuralı değiştirilmeden önce örnek set ve written approval gerekir.

## Salt okunur teşhis

1. Provider event ID, normalized message ID, occurred/received zamanı ve auth sonucunu incele.
2. `provider_message_ids`, submit attempt ve mevcut terminal state bağını tenant/deployment scope ile karşılaştır.
3. Aynı event’in replay, stale veya identity-conflict olduğunu sınıflandır.

## Değişiklik

Eşleşmeyen olayı quarantine/reconciliation kuyruğunda tut. Provider CDR ile tekil bağ kanıtlanırsa onaylı resolution RPC’sini kullan; terminal state’i doğrudan güncelleme.

## Doğrulama ve rollback

Tek durum geçişi, tek finans etkisi, append-only audit ve tekrar DLR’de replay sonucu doğrulanır. Yanlış eşleme görülürse otomasyonu durdur ve forward-fix prosedürüne geç.

## Eskalasyon ve olay sonrası

Tek provider gecikmesi P2; geniş teslim görünürlüğü kaybı P1’dir. Normalizasyon kuralı, provider ticket’ı ve eklenen regression fixture’ı olay kaydına bağlanır.
