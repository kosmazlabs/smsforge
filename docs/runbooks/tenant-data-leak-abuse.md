# Tenant veri sızıntısı ve abuse

## Amaç

IDOR/BOLA/RLS ihlali, hassas veri ifşası, credential kötüye kullanımı veya gönderim abuse olayını sınırlamak.

## Ön koşullar ve güvenlik riski

Kanıt korunur; production verisi kopyalanmaz. Impersonation yalnız süreli, gerekçeli, iki kişi onaylı ve tam auditli olabilir.

## Salt okunur teşhis

Request/trace kimliği, auth session, membership sürümü, DB rolü, tenant token, endpoint ve audit hash-chain incelenir. SMS metni/tam MSISDN görüntülenmez.

## Değişiklik

Etkilenen API key/session/tenant veya route’u dar kapsamda revoke/fence et; global kill yalnız aktif yayılımda kullanılır. Delil legal hold’a alınır ve güvenlik/hukuk bildirim süreci başlatılır.

## Doğrulama ve rollback

Cross-tenant negatif test, session revoke, key rotasyonu, RLS ve log redaction doğrulanır. Containment geri alınmadan önce kök neden düzeltmesi ve bağımsız güvenlik onayı gerekir.

## Eskalasyon ve olay sonrası

Aktif ifşa P0’dır. KVKK/hukuk sorumlusu, incident commander ve yönetim hemen çağrılır; etki alanı, süre, veri sınıfı, bildirim kararı ve düzeltmeler kaydedilir.
