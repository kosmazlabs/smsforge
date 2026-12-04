# İYS kesintisi ve toplu RET

## Amaç

İYS erişilemezken ticari gönderimi güvenli biçimde durdurmak ve toplu RET sinyalini en geç 60 saniyede submit edilmemiş işlere uygulamak.

## Ön koşullar ve güvenlik riski

- Ticari ileti policy’si fail-closed’dur; transactional/OTP sınıfı yalnız server-side sınıflandırmayla ayrılır.
- RET verisi silinmez veya geriye dönük yeniden yazılmaz; kaynak ve policy sürümü audit edilir.

## Salt okunur teşhis

İYS cache yaşı, timeout/hata sınıfı, pull lag, son başarılı cursor ve RET backlog’u incelenir. Ticari, transactional ve OTP kuyrukları ayrı ölçülür.

## Değişiklik

İYS freshness sınırı aşıldığında ticari dispatch’i durdur. Toplu RET batch’ini idempotent cursor ile uygula; pending/scheduled recipientleri yeniden compliance’a sok ve henüz submit edilmemişleri blokla.

## Doğrulama ve rollback

RET örneğinin tüm giriş kanallarında bloklandığını, OTP/transactional policy’nin yanlış açılmadığını ve audit/outbox kayıtlarının tekil olduğunu doğrula. RET uygulanmasını rollback etme; hatalı kaynak için hukuk/uyum onaylı forward-fix kullan.

## Eskalasyon ve olay sonrası

On dakikayı aşan pull lag P2, kontrolsüz ticari gönderim P0’dır. İYS olay numarası, etkilenen tenant/recipient token sayısı ve policy düzeltmesi kaydedilir.
