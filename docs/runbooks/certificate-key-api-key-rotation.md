# Sertifika, anahtar ve API key rotasyonu

## Amaç

TLS/JWT/webhook/provider/KMS/API anahtarlarını kesintisiz ve denetlenebilir biçimde döndürmek; sızıntıda eski materyali hızla iptal etmek.

## Ön koşullar ve güvenlik riski

- Production secret değeri env, ticket, terminal geçmişi veya repo içine yazılmaz.
- İki kişi kontrolü, secret manager audit’i, sahip/sona erme tarihi ve rollback materyali gerekir.

## Salt okunur teşhis

Expiry, issuer/kid, aktif/önceki sürüm, consumer trust, projected file permission ve son başarılı kullanım metriği incelenir. Değer değil yalnız fingerprint/version kaydedilir.

## Değişiklik

Yeni sürümü ekle, dual-trust penceresinde canary doğrula, publisher/signing’i yeni sürüme geçir, tüm consumerları gözle ve süre sonunda eski sürümü revoke et. Sızıntıda dual pencere kısaltılır ve incident açılır.

## Doğrulama ve rollback

Login/JWKS, provider submit, webhook imza, SMPP bind, DB/KMS decrypt ve eski sürümün beklenen sürede reddi doğrulanır. Yeni sürüm başarısızsa yayın yönünü eski geçerli sürüme döndür; sızmış anahtara rollback yapılmaz.

## Eskalasyon ve olay sonrası

30 günden az expiry P3; aktif sızıntı P0’dır. Fingerprint, geçiş saatleri, revoke kanıtı ve kök neden kaydedilir.
