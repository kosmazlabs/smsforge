# Kullanıcı, operasyon ve devir kılavuzları

Bu dizin, planın 18.8, 18.11 ve 22.5 bölümlerindeki insan tarafından
okunabilir teslimatların repo içi başlangıç noktasıdır. Kılavuzlar mevcut
OpenAPI, Makefile, web rota manifesti ve runbook yüzeylerine dayanır; bir
kılavuzun varlığı kullanıcı kabulünün, production hazırlığının veya eğitimin
tamamlandığı anlamına gelmez.

## Kılavuzlar

- [Müşteri yöneticisi kılavuzu](customer-admin-guide.md): tenant rolleri,
  müşteri çalışma alanları, güvenli günlük kullanım ve bilinen kapalı yüzeyler.
- [Platform operasyonları kılavuzu](platform-operations-guide.md): `/ops/*`
  çalışma alanları, güvenli teşhis, kontrollü inceleme işlemleri ve runbook
  yönlendirmesi.
- [Geliştirici API quickstart](developer-api-quickstart.md): BFF/API key,
  idempotency, cursor, hata, webhook ve tenant SMPP sözleşmeleri.
- [Yerel kurulum ve doğrulama](local-install-and-validation.md): mode-0600
  kimlik bilgileri, Compose profilleri, gerçek doğrulama komutları ve
  local/production ayrımı.
- [Release ve devir kontrol listesi](release-handover-checklist.md): go/no-go,
  kanıt, eğitim, kullanıcı doğrulaması, sorumluluk devri ve hypercare kaydı.

## Gerçeklik etiketleri

Bu kılavuzlarda aşağıdaki anlamlar korunur:

| Etiket | Anlam |
|---|---|
| `LOCAL-IMPLEMENTED` | Repo içinde yüzey ve odaklı test vardır; faz çıkışı değildir. |
| `REVIEWER-BLOCKED` | Migration, grant, seed veya runtime wiring için açık insan onayı gerekir. |
| `EXTERNAL-BLOCKED` | Hukuki/ticari karar, canlı credential, sertifikasyon veya hedef ortam gerekir. |
| `NOT_RUN` | İstenen kabul/eğitim/devir seremonisi çalıştırılmamış ve incelenmemiştir. |

For each release candidate, inspect the route capability status directly in
[`module-catalog.ts`](../../apps/web/src/features/operations/module-catalog.ts)
and the [Roadmap](../../ROADMAP.md). `write-backed` in the route manifest means
the primary operation reaches the live backend; `mixed`, `read-only`, and
`fail-closed` explicitly distinguish narrower surfaces.

## Güvenlik ve kanıt sınırı

- Parola, bearer, API key, SMPP parolası, webhook secret, tam MSISDN veya mesaj
  gövdesi ticket, ekran görüntüsü, log ya da kanıt dokümanına konmaz.
- Yerel kimlik bilgileri yalnız `make local-credentials-path` komutunun
  döndürdüğü mode-0600 dosyadan okunur; yardımcı komut secret değer basmaz.
- Local fake adapter sonucu canlı İYS/KEP/e-imza/ödeme/fatura veya operatör
  kabulü değildir.
- Production topolojisi tek writable primary ile fencing uygulanmış sıcak
  yedektir. Active-active değildir.
- Çalıştırılmamış bir adım `PASS` yapılmaz. Eğitim ve temiz-kullanıcı
  doğrulamasının kopyalanabilir `NOT_RUN` kaydı
  [release/devir kontrol listesinde](release-handover-checklist.md#8-eğitim-ve-temiz-kullanıcı-doğrulama-kaydı)
  bulunur.
