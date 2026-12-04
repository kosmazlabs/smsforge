# Provider throttle, failover ve SMPP bind flap

## Amaç

Provider throttle, belirsiz submit, route kaybı veya tekrarlayan SMPP bind kopmasını business duplicate oluşturmadan yönetmek.

## Ön koşullar ve güvenlik riski

- Global/site/tenant/route/canary gönderim kapıları ve aktif deployment epoch doğrulanır.
- Belirsiz submit yeniden gönderilmez; önce reconciliation uygulanır.
- Reconciliation bakım döngüsü yalnız açıkça yapılandırılmış tek tenant ve provider için primary sahada çalışır; sıcak yedek outcome sorgusu yapmaz.
- Failover hedef provider fiyat, sender, ülke, encoding, DLR ve uyum kabiliyetleri bakımından onaylı olmalıdır.

## Salt okunur teşhis

1. Provider/Route dashboard’unda submit sonucu, latency, throttle, circuit ve bind state’i incele.
2. Son başarılı bind/submit/DLR zamanını; provider message ID ve attempt kimliğini payloadsız kaydet.
3. Fencing authority’de tek aktif site/epoch ve credential/root-CA sürelerini doğrula.
4. Provider status/CDR kanalını olay saati ve route kimliğiyle karşılaştır.
5. `PROVIDER_MAINTENANCE_TENANT_ID` bağının olay tenantı ile aynı olduğunu ve bakım worker readiness durumunu doğrula; payload veya provider kimliklerini loga kopyalama.

## Değişiklik

1. AIMD limitini azalt veya route kill switch’i etkinleştir; in-flight belirsiz attemptleri reconciliation’a taşı.
2. SMPP flap’te yeni bind denemelerini jitter/backoff ile sınırla; aynı system_id ile paralel bind açma.
3. Failover yalnız onaylı route snapshot ve canary teslim/DLR doğrulamasından sonra açılır.

Gönderim kill switch’i bakım sorgusunu kapatmaz. Bakım worker’ını ancak provider sorgusunun yan etkisiz olmadığı, tenant bağının yanlış olduğu veya fencing authority’nin güvenilir olmadığı kanıtlanırsa durdur. Veritabanında reconciliation satırını elle `checking`, `open` veya `resolved` durumuna çekme.

## Doğrulama ve rollback

Canary submit/DLR, pacing, tek provider etkisi ve cüzdan hold/capture sonucu doğrulanır. Ayrıca outcome sorgusunun submit üretmediğini, stale/concurrent sonucun `not_claimed` kaldığını ve case’in `checking` durumunda takılmadığını doğrula. Throttle veya bilinmeyen sonuç artarsa failover route’u kapat, önceki route’u otomatik açma; provider teyidi ve reconciliation bekle.

## Eskalasyon ve olay sonrası

Tek provider etkisi P2; tüm route kaybı P1; çift gönderim riski P0’dır. Provider ticket ID, limit değişimi, etkilenen attempt sayısı, CDR sonucu ve kalıcı kapasite aksiyonu kaydedilir.
