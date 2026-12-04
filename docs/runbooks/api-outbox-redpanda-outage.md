# API, outbox ve Redpanda kesintisi

## Amaç

Mesaj kabul API’si, kalıcı outbox veya Redpanda akışındaki kesintiyi veri kaybı ve iş kopyası oluşturmadan sınırlandırmak.

## Ön koşullar ve güvenlik riski

- Olay sahibi, mesajlaşma ve veritabanı on-call kişileri atanır; production değişikliği iki kişi kontrolündedir.
- Outbox satırı silmek, offset ileri almak, topic yeniden yaratmak ve kör replay yasaktır.
- SMS gövdesi, MSISDN veya tenant verisi terminale/loga çıkarılmaz.

## Salt okunur teşhis

1. SLO ve Message Pipeline dashboard’larında site, topic ve consumer-group boyutunu doğrula.
2. `/health/ready` sonuçlarını, outbox en yaşlı kayıt yaşını, consumer lag/ISR ve DB connection/lock sinyallerini kaydet.
3. Aynı `event_id` için DB outbox durumu ile broker offsetini yalnız hash/kimlik alanları üzerinden karşılaştır.
4. Kabul API’sinin commit öncesi mi sonrası mı hata verdiğini request/correlation kimliğiyle ayır.

## Değişiklik

1. DB sağlıksızsa mesaj kabulünü kontrollü `503`/backpressure’a geçir; kalıcı commit teyit edilmeden başarı dönme.
2. Broker sağlıksızsa outbox publisher’ı durdur; business transaction ve outbox yazımı açık kalabilir.
3. ISR düzeldikten sonra tek consumer-group’u kontrollü aç; DLQ ve bilinmeyen event sürümünü ayrı tut.

## Doğrulama ve rollback

- Kabul edilen örnek mesajın tek DB kaydı, tek outbox kimliği ve tek business effect’i olduğunu kanıtla.
- Lag düşüyor, p95/p99 SLO’ya dönüyor ve retry fırtınası oluşmuyorsa değişikliği sürdür.
- Kötüleşirse son worker/gateway değişikliğini geri al; migration için rollback yerine onaylı forward-fix/restore kararını kullan.

## Eskalasyon ve olay sonrası

P1’de beş dakika içinde platform sorumlusunu; veri kaybı/çift etki şüphesinde P0 incident commander’ı çağır. Olay sonrası zaman çizelgesi, kök neden, kayıp/kopya kanıtı, kapasite eşiği ve kalıcı aksiyon sahibi/termini kaydedilir.
