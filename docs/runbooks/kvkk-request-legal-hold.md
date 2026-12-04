# KVKK talebi ve legal hold

## Amaç

Veri sahibi talebi, silme/erişim/düzeltme ve legal hold çatışmasını hukukça onaylı retention policy ile yönetmek.

## Ön koşullar ve güvenlik riski

Talep sahibinin kimliği ve yetkisi doğrulanır. Legal hold kapsamı hukuk onayı olmadan daraltılmaz; WORM evidence değiştirilmez.

## Salt okunur teşhis

Tenant, subject token, veri sınıfı, retention policy sürümü, hold kapsamı, veri lokasyonları ve audit zinciri envanterlenir. Gereksiz plaintext açılmaz.

## Değişiklik

Onaylı DSAR workflow’u ile export/redaction/deletion görevleri oluştur. Hold altındaki kayıt için silme yerine erişim kısıtı ve hukuk gerekçesi kaydet; türetilmiş cache/indexleri aynı job kimliğiyle temizle.

## Doğrulama ve rollback

Arama indeksleri, obje deposu, rapor/export ve cache dahil kapsam kanıtlanır; başka tenant verisi çıkmadığı doğrulanır. Yanlış silme geri alınamaz olduğundan her destructive adım iki kişi onayı ve dry-run listesi gerektirir.

## Eskalasyon ve olay sonrası

Hukuk/KVKK sorumlusu talep anında atanır; süre ihlali P1/P2’dir. Karar, kapsam hash’i, tamamlanma kanıtı ve sonraki policy gözden geçirme tarihi kaydedilir.
