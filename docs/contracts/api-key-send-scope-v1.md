# API anahtarı gönderim yetkisi — scope hash v1

Bu sözleşme migration 080 ile `apikey.SendAuthorizationScope.Hash` arasında
ortaktır. Hash bir imza, MAC veya yetki belgesi değildir. Yalnız doğrulanmış
e-imza kaydının hangi anahtar işlemini kapsadığını bağlar. Gerçek e-imza
verifier/writer ve kullanıcı akışı ayrıca tamamlanmalıdır; SQL testindeki
sentetik kanıt gerçek sertifika doğrulaması sayılmaz.

UTF-8 aşağıdaki on alanı sırayla, araya tek LF (`0a`) koyarak birleştirir.
Son satır sonunda LF yoktur. Sonuç SHA-256'dır:

1. Literal `sms-platform/api-key-send/v1`.
2. Deployment UUID.
3. Tenant UUID.
4. Doğrulanan imza sahibi/anahtarı oluşturan aktör UUID.
5. İmzadan **önce** ayrılmış anahtar UUID.
6. Servis hesabı UUID.
7. Bytewise sıralı, virgülle birleşmiş izinler.
8. Bytewise sıralı, virgülle birleşmiş canonical CIDR listesi.
9. Gönderim yetkisinin bitişi: UTC Unix mikro-saniye, ondalık tam sayı.
10. Anahtarın bitişi: aynı biçim.

UUID'ler canonical küçük harftir. İzinler yalnız `tenant.read`, `message.read`,
`message.send`; gönderim hash'inde `message.send` zorunludur. Tekrarlar yasak.
1–64 CIDR gerekir; `/0`, IPv4-mapped IPv6 ve tekrarlar reddedilir. Go tarafı
host bitlerini maskeler; imza öncesi normalize edilen liste kullanıcıya da
gösterilmelidir. Mikro-saniyeden hassas zamanlar hash girişinde reddedilir.
İmza challenge üreticisi saatleri açıkça mikro-saniyeye kırpmalıdır.

Anahtar plaintext'i, HMAC pepper/digest, sertifika içeriği ve tarayıcı/Auth
credential'ı scope içinde bulunmaz. Prefix/digest imza sonrasında rastgele
üretilebilir; key UUID ve tek kullanımlık e-imza indeksi yeniden yetkilendirme
olmaksızın farklı anahtar üretilmesini engeller.

DB create v2 aktif deployment/tenant/servis hesabını, oluşturucunun
`iam.api_key.manage` ve devrettiği her izni, 90 günlük anahtar üst sınırını,
e-imzanın exact tenant/aktör/amaç/scope bağı ile geçerlilik ve iptal durumunu
doğrular. Doğrulama kaydının kendi üst sınırı sekiz saattir. Anahtarın gönderim
izni hem kendi hem e-imzanın bitişinden uzun olamaz.

Find v2 ve güvenlik kaydı yazan mark-last-used v2 aynı yetkiyi yeniden
doğrular. Gönderim yetkisi bitmiş/iptal edilmiş anahtarın **okuma izinleri de
kapatılır**; bağımsız salt-okunur anahtar kullanılabilir. Eski bağlı olmayan
gönderim anahtarları silinmez veya otomatik yetkilendirilmez; v2'de reddedilir.
Süresiz ya da açık IP listeli tarihsel anahtarlar da v2'de kullanılamaz.

Eski v1 SQL ve geliştirici merkezinin yalnız okuma anahtarı üretimi korunur;
normal Go Auth yalnız v2 okur. v1 ile oluşturulan bağlı olmayan bir gönderim
anahtarı v2 kimlik doğrulamasını geçemez. Salt-okunur eski anahtarlar ancak
yeni scope/IP/90-gün süre sınırlarını zaten sağlıyorsa okunur. Hiçbir v1 kayıt
migration sırasında değişmez. Bound anahtarın yetki alanları immutable'dır;
değişiklik için iptal ve yeni imza/anahtar gerekir.

Mark-last-used key satırını kilitler, key iptaliyle serileşir ve geç gelen
kullanımın zamanı/IP'yi geri almasını önler. Kimlik doğrulama bir sonraki
dispatch'e sınırsız yetki vermez: SendGate gönderim anında uygunluğu ayrıca
kontrol etmelidir. Başlamış dış etkiler iptal kaydıyla geri alınmış sayılmaz.

Testler: `internal/auth/apikey/send_authorization_scope_test.go` ve
`supabase/tests/080_iam_api_key_v2_attacks.sql`. Aynı literal framing vektörü
bağımsız Go ve PostgreSQL uygulamalarında doğrulanır.
