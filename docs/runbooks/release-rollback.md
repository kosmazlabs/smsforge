# Release rollback ve forward-fix

## Amaç

Uygulama release regresyonunu aynı imzalı digest ve migration uyumluluğu korunarak geri almak.

## Ön koşullar ve güvenlik riski

Image digest, SBOM/provenance, config schema ve migration manifest eşleşir. Production DDL geri silinmez; veri migrationı için önceden onaylı forward-fix/restore kararı gerekir.

## Salt okunur teşhis

Canary/business metrikleri, error budget, image/migration/config kimliği, consumer event uyumu ve önceki release smoke sonucu karşılaştırılır.

## Değişiklik

Yeni side effect feature flag’ini kapat, worker drain uygula ve uygulama digestini son temiz sürüme döndür. Consumer compatibility korunmuyorsa publisher’ı önce durdur.

## Doğrulama ve rollback

Tenant izolasyonu, idempotency, ledger, submit/DLR ve callback smoke geçer. Rollback kötüleşirse yeni rollout’u durdur ve onaylı forward-fix uygula; farklı migration manifestli binary çalıştırma.

## Eskalasyon ve olay sonrası

SLO etkisi P1/P2, veri bütünlüğü P0’dır. Bad digest, ilk sinyal, karar sahibi, smoke kanıtı ve regression testi kaydedilir.
