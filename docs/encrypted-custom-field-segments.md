# Şifreli custom-field segmentleri: blind-index uygulama sözleşmesi

Durum: **migration-free domain/crypto katmanı hazır; veritabanı ve HTTP entegrasyonu onay bekliyor.**

This design document covers the custom field, dynamic segment, and encrypted blind-index architecture for SMSForge (targeted for v1.1).
kişi bazlı kampanya hedefleme gereksinimlerini tamamlamak için uygulanacak
tasarımı tarif eder. Belgenin varlığı veya Go paketinin derlenmesi, şifreli
custom-field segmentinin bugün production'da kullanılabildiği anlamına gelmez.

## 1. Bugünkü gerçek durum ve güvenlik sınırı

Mevcut sistemde:

- `contacts.contacts.attributes_ciphertext` tüm özel alanları tek bir şifreli
  JSON nesnesi olarak tutar.
- Manual contact create, CSV/XLSX import ve duplicate-update yolları yalnız
  ciphertext yazar; sorgulanabilir özel alan indeksi üretmez.
- `contacts.control_estimate_segment` kuralda `attributes.*` gördüğünde SQLSTATE
  `0A000` ile `encrypted attribute segment estimate is unavailable` döndürür.
- Mevcut `segment_versions.rule_ast`, attribute predicate değeri verilirse bu
  değeri plaintext JSON string olarak saklayabilecek bir v1 sözleşmedir.
- Küçük kampanya local materializer'ı ciphertext'i açıp bellekte eşleştirebilir;
  bu davranış bir milyon alıcı için sorgulanabilir indeks veya production
  estimate yerine geçmez.

Bu nedenle şu kurallar korunur:

1. Migration 055 uygulanana ve tüm write/query yolları atomik olarak bağlanana
   kadar attribute segmenti **fail-closed** kalır.
2. Client-side decrypt/filter, ciphertext'i toplu biçimde API'ye çıkarma veya
   v1 AST içine attribute plaintext koyma geçici çözüm değildir.
3. İndeks depolaması olmadan `BuildWriteMaterial` çağırıp contact write'ını
   başarılı saymak yasaktır.
4. Mevcut migration dosyaları değiştirilmez. 053 ve 054 ayrı güvenlik
   onaylarına ayrıldığı için bu çalışma için önerilen yeni dosya
   `20260823005500_encrypted_custom_field_blind_indexes.sql` olur.

## 2. Migration-free Go teslimatı

`internal/contacts/blindindex` paketi yalnız domain, canonicalization, HMAC ve
port sözleşmesini sağlar. Veritabanına, HTTP handler'a, campaign repository'ye
ve mevcut contact/import write-path'lerine bağlı değildir.

Temel API:

- `NewScope`: canonical lower-case deployment ve tenant UUID'si ister.
- `NewFieldDefinition`: immutable field UUID, ASCII field key, data type ve
  enum allow-list bağını kurar.
- `Canonicalize`: plaintext'i typed canonical value'ya çevirir; sonucu JSON'a
  veya loga çıkarmaya izin vermez.
- `CanonicalValue.Destroy/Close`: token üretimi biter bitmez canonical plaintext
  backing slice'ını deterministik olarak siler; caller `defer value.Close()`
  kullanmalıdır.
- `BuildWriteMaterial`: her writable key version için bir equality ve bir
  existence token üretir.
- `BuildQueryMaterial`: equality, `in` ve `exists` için readable key
  version'ların tokenlarını üretir.
- `MACKey` ve `KeyProvider`: local HMAC, Vault Transit, HSM veya KMS adapter'ı
  için secret-manager portudur.
- `AtomicWriter`: ciphertext ile tokenların aynı DB transaction/revision içinde
  yazılması gereken gelecek adapter portudur.
- `Estimator`: tokenları HTTP'ye döndürmeden tenant-scoped count üretmesi gereken
  gelecek query portudur.

Paket loglama yapmaz. Canonical value, field definition, in-process key, key
ring, write/query material ve token material:

- tüm `fmt` verb'lerinde redakte edilir;
- `json.Marshal` çağrısını `ErrSensitiveSerialization` ile reddeder;
- raw input'u error message içine eklemez;
- key-provider error'ını dışarı sızdırmadan `ErrKeyUnavailable` yapar.

Token getter'ı yalnız gelecekteki trusted DB adapter'ın `bytea` parametresi
içindir. Tokenı log, trace, audit payload, browser response veya evidence
dosyasına koymak yasaktır; token düşük entropili değerler için membership
oracle'a dönüşebilir.

## 3. Strict canonicalization v1

Canonicalization version her token satırında `1` olarak saklanır. Bu tablodaki
bir kural ileride değişirse aynı version altında davranış değiştirilmez; yeni
version, dual-read ve backfill gerekir.

| Tip | Kabul edilen canonical davranış | Fail-closed örnekleri |
|---|---|---|
| `text` | 1–256 byte, valid UTF-8, zaten NFC, exact case, yalnız içte ASCII space | leading/trailing space, NFD/decomposed mark, control, tab/newline, non-ASCII whitespace, bidi/zero-width format, private-use, combining mark, noncharacter |
| `number` | locale bağımsız decimal; en çok 38 digit, scale en çok 18; fractional trailing zero atılır; negatif sıfır `0` olur | `+1`, `01`, `1,25`, `.5`, `1.`, exponent, NaN/Inf, precision/scale taşması |
| `boolean` | yalnız exact `true` veya `false` | `TRUE`, `False`, `1`, `0`, whitespace |
| `date` | yalnız Gregorian `YYYY-MM-DD`, yıl 0001–9999, gerçek takvim tarihi | `24.08.2026`, timezone/timestamp, kısa ay/gün, geçersiz leap date, yıl `0000` |
| `enum` | `text` kuralları + field definition'daki exact allow-list üyeliği | case-fold, allow-list dışı değer, duplicate/ambiguous enum tanımı |

Önemli semantik kararlar:

- Unicode metin sessizce normalize edilmez. Canonical NFC olmayan input
  reddedilir; böylece import, manual create ve query farklı normalize edilmiş
  stringleri yanlışlıkla eşit saymaz.
- Locale-aware lowercase/casefold yapılmaz. Türkçe `I`, `İ`, `i`, `ı` farklı
  exact değerlerdir.
- Boş/missing alan bir değer tokenı değildir. Alanın yokluğu ilgili
  contact-field token satırlarını silerek temsil edilir. `exists`, özel bir
  domain-separated presence token ile çalışır.
- Enum ve boolean equality sızıntısı yüksek olabileceği için estimate izni,
  rate limit ve audit zorunludur.

## 4. Token protokolü

Algoritma `HMAC-SHA-256` ve en az 256-bit tenant-scoped secret kullanır.
Değişken uzunluklu label/UUID/key/value parçaları `uint32` big-endian
length-prefix ile çerçevelenir; canonicalization version `uint16`, key version
`uint32`, token kind ve data type ise sabit genişlikli big-endian/raw scalar
olarak yazılır. String birleştirme yapılmaz.

MAC payload sırası:

1. domain label: `sms/custom-field-blind-index`
2. canonicalization version (`uint16`, big endian)
3. key version (`uint32`, big endian)
4. token kind: `equality` veya `exists`
5. typed data type
6. deployment UUID bytes
7. tenant UUID bytes
8. immutable custom-field UUID bytes
9. field key bytes
10. equality için canonical value bytes; exists için boş frame

Sonuç satırı şu bağları taşır:

```text
(deployment_id, tenant_id, field_definition_id, data_type,
 canonicalization_version, key_version, token_kind, token[32])
```

Aynı tenant+field+type+key version içindeki aynı canonical değer aynı tokenı
üretir. Deployment, tenant, field UUID, field key, type, token kind veya key
version değişince token değişmek zorundadır. Bu, tenant/field/type substitution
saldırılarını önler; aynı alan içindeki equality/frequency sızıntısını ortadan
kaldırmaz.

### 4.1 Protokol v1 golden uyumluluk kuralı

Canonicalization/protokol version `1` aktif kaldığı sürece MAC serialization
byte-for-byte immutable'dır. Domain label, `uint32` frame uzunlukları, frame
sırası, UUID byte gösterimi, token-kind/data-type byte'ları ve version
alanlarının big-endian sırası değiştirilemez. Go, HSM/KMS veya başka dildeki
her adapter aşağıdaki tamamen sentetik/public vektörleri birebir üretmelidir.
Data type kimlikleri v1 wire sabitidir; enum/iota sırası gibi yeniden
numaralandırılamaz:

| Canonical type | Go sabiti | Protokol v1 numeric type ID |
|---|---|---:|
| text | `TypeText` | 1 |
| number | `TypeNumber` | 2 |
| boolean | `TypeBoolean` | 3 |
| date | `TypeDate` | 4 |
| enum | `TypeEnum` | 5 |

Tüm vektörlerin ortak key/scope girdileri:

```text
HMAC key (hex, boşlukları kaldır):
00010203 04050607 08090a0b 0c0d0e0f 10111213 14151617 18191a1b 1c1d1e1f
canonicalization version: 1
key version: 0x01020304
deployment: 00112233-4455-4677-8899-aabbccddeeff
tenant:     fedcba98-7654-4321-8abc-def012345678
```

Her tipin canonical field/value girdisi ve beklenen iki tokenı aşağıdadır.
Hex tokenlardaki boşluklar karşılaştırmadan önce kaldırılır:

```text
[text / numeric type ID 1]
field ID:   01234567-89ab-4cde-8f01-23456789abcd
field key:  city_name
canonical equality value: Ankara
equality token:
82fcb57b 7174e794 9ad5ab8f e21b06c7 72232df2 ba67c044 298271b3 0b041684
exists token:
a0a10521 81a93485 2a705303 61c823bf 1f823ec1 67fb0168 72e100f8 270d27d0

[number / numeric type ID 2]
field ID:   11234567-89ab-4cde-8f01-23456789abcd
field key:  account_balance
canonical equality value: 12345678901234567890.123456789012345678
equality token:
796c9338 95826585 750cfcb0 03232223 12af8f0a f9962df3 67e8208f b291f873
exists token:
f1aab0f2 05c2f970 f27e5692 09366b0c 1bc24c92 7bdf75ab 46d7e0c9 9f925396

[boolean / numeric type ID 3]
field ID:   21234567-89ab-4cde-8f01-23456789abcd
field key:  marketing_opt_in
canonical equality value: true
equality token:
fd60546a 2287db76 ab8446f4 b2741d2e 2d26d0da 5073fbc4 ecf5c9a5 05424284
exists token:
b11d99e8 e49eaadc 2cbc20b3 23fc66a7 64208674 93ddc384 18ea7849 827ed237

[date / numeric type ID 4]
field ID:   31234567-89ab-4cde-8f01-23456789abcd
field key:  signup_date
canonical equality value: 2024-02-29
equality token:
70ce5a96 c93f6c47 78e51903 94f89f91 985b0f95 d4978ce0 dd7e8eed 5fef3150
exists token:
a8021184 f46548ec 5010ca6a ac21c571 f6e5a6b5 e3d61255 8d5e1527 e2f53f93

[enum / numeric type ID 5]
field ID:   41234567-89ab-4cde-8f01-23456789abcd
field key:  customer_tier
allowed values: bronze, gold, platinum
canonical equality value: gold
equality token:
9740d132 8844bb18 c582013d eaee9ac3 fdc57745 1866d7a5 aa0fbaf8 af145887
exists token:
b180ee37 d544cea1 a1947caa 5bb3231b c513a8ff bce2260e 47f348a5 474e6189
```

Bu değerler production tokenı veya secret değildir; yalnız protokol fixture'ıdır.
Golden test drift yakaladığında vektörü yeni çıktıyla güncellemek yasaktır.
Değişiklik kasıtlıysa yeni canonicalization/protokol version tanımlanır ve
dual-read/backfill akışı uygulanır; version `1` altında wire format yeniden
yorumlanmaz. Test paketi ayrıca `CanonicalBoolean(true/false)`, geçerli tarih
sınırları ve toplam 38 digit/18 scale number sınırını `Canonicalize` ->
`BuildWriteMaterial` yolundan geçirir.

## 5. Desteklenen predicate matrisi

| Predicate | Durum | Derleme semantiği |
|---|---|---|
| `eq` | Desteklenir | Her readable key version için equality token; SQL'de OR |
| `in` | Desteklenir | En çok 100 unique canonical değer × readable version; SQL'de OR |
| `exists` | Desteklenir | Her readable version için presence token; SQL'de OR |
| `neq` | Desteklenmez | Missing/null ve rotation complement semantiği belirsiz; fail-closed |
| `prefix` | Desteklenmez | Exact HMAC tokenından türetilemez; fail-closed |
| `contains` | Desteklenmez | N-gram/token patlaması ve ek leakage; fail-closed |
| `<`, `<=`, `>`, `>=`, `between` | Desteklenmez | Order-preserving/encrypted range index yok; fail-closed |

Unsupported operator geldiğinde client'a generic `operation_unavailable`
dönülür. Plaintext, field value veya token error'a eklenmez. “Küçük veri setinde
decrypt edip dene” fallback'i production davranışı değildir.

## 6. 055 migration tasarımı — onay gelmeden uygulanmayacak

Bu bölüm uygulayacak diğer AI için bağlayıcı tasarımdır; şu anda hiçbir table,
function, role veya grant eklenmemiştir.

### 6.1 Şema değişiklikleri

`contacts.custom_field_definitions` için additive kolonlar:

- `segment_index_status`: `disabled | preparing | active | rotating | failed`
- `canonicalization_version`: active index sözleşmesi
- `attributes_schema_version` veya eşdeğer immutable definition revision
- enum allow-list için şifreli/controlled metadata; browser'a ham düşük
  entropili değerlerin gereksiz projection'ı verilmemeli

`contacts.contacts` için optimistic concurrency sağlayan monoton
`attributes_version bigint` eklenmeli. Ciphertext update ve indeks replacement
aynı statement/transaction içinde aynı version'a bağlanmalı.

Yeni tablolar:

1. `contacts.custom_field_index_key_versions`
   - `(deployment_id, tenant_id, key_version)` tenant-bound metadata
   - `canonicalization_version`, `state`, `activated_at`, `retired_at`
   - yalnız opaque external key reference hash; secret/key/plaintext yok
   - tek active primary ve bounded previous version constraint'i
2. `contacts.contact_custom_field_blind_indexes`
   - `deployment_id`, `tenant_id`, `contact_id`, `field_definition_id`
   - `attributes_version`, `data_type`, `canonicalization_version`
   - `key_version`, `token_kind`, `value_token bytea`
   - `octet_length(value_token)=32`
   - unique `(tenant_id, contact_id, field_definition_id,
     canonicalization_version, key_version, token_kind, value_token)`
3. `contacts.segment_attribute_predicates`
   - immutable `segment_version_id`, bounded node path/id, field definition,
     operator ve value count
   - plaintext predicate value yok
4. `contacts.segment_attribute_predicate_tokens`
   - predicate node, canonicalization/key version, token kind ve token
   - HTTP/API projection'ına açılmaz
5. `contacts.custom_field_index_backfill_jobs`
   - tenant, field, source/target version, state, lease/fencing epoch,
     keyset fingerprint, cursor, counters ve non-PII error code
   - cursor keyset pagination; offset yok

Zorunlu indeksler:

```text
(tenant_id, field_definition_id, token_kind,
 canonicalization_version, key_version, value_token, contact_id)

(tenant_id, contact_id, field_definition_id)

(tenant_id, segment_version_id, node_id,
 canonicalization_version, key_version)
```

Her yeni tenant table:

- `ENABLE ROW LEVEL SECURITY` ve `FORCE ROW LEVEL SECURITY` alır;
- `(deployment_id, tenant_id)` ile `platform.tenants`a;
- `(tenant_id, contact_id)`, `(tenant_id, field_definition_id)` ve
  `(tenant_id, segment_version_id)` ile aynı tenant composite FK'lerine bağlanır;
- tek kolonlu cross-tenant FK veya join kabul etmez;
- owner role için bile `private.current_deployment_id()` ve
  `private.current_tenant_id()` şartlı policy kullanır.

### 6.2 Plaintext içermeyen segment v2

V1 `rule_ast` attribute value saklamak için kullanılmamalıdır. Migration 055:

1. Relational node'ları (`contact_id`, `list_id`, `tag`, `created_at`) mevcut
   bounded AST semantiğinde bırakır.
2. Attribute node için public/saklanan structural AST yalnız operator,
   immutable `field_definition_id`, node ID/path ve value count içerir.
3. API bellekte gelen değerleri field type'a göre canonicalize eder, readable
   keyset ile query material üretir ve canonical plaintext'i hemen bırakır.
4. Tokenlar `segment_attribute_predicate_tokens` tablosuna immutable yazılır.
5. `control_add_segment_version_v2` structural AST ile token manifest hash'ini,
   exact node/value/version cardinality'sini ve key metadata durumunu doğrular.
6. Get/list projection token veya plaintext predicate value döndürmez; UI
   masked metadata ve `value_count` görür. Düzenleme yeni version oluşturur.

Hash yalnız token manifesti ve yapısal AST'yi bağlar. Audit event içinde raw
value, canonical value, token veya key reference bulunmaz.

### 6.3 SECURITY DEFINER RPC yüzeyi

İsimler migration sırasında repository naming standardıyla kesinleştirilir;
gerekli yetenekler şunlardır:

- contact ciphertext + tam field-index replacement'ı **tek serializable tenant
  transaction** içinde yapan write RPC/adapter boundary;
- duplicate-update sırasında eski field tokenlarını silip yeni exact seti yazan
  aynı boundary;
- plaintext içermeyen `control_add_segment_version_v2`;
- yalnız token join'i yapan `control_estimate_segment_v2`;
- primary/fenced worker için bounded claim/load/apply/finalize backfill RPC'leri;
- key rotation state transition'ı için ayrı privileged, audit'li yönetim RPC'si.

Her function:

- `SECURITY DEFINER SET search_path = ''` kullanır;
- ilk iş olarak deployment, tenant, actor ve request context doğrular;
- schema-qualified `pg_catalog` ve table/function isimleri kullanır;
- owner'ı `NOLOGIN`, `NOBYPASSRLS` olur;
- `PUBLIC`, `anon`, `authenticated`, `service_role` ve gereksiz runtime
  rollerinden `EXECUTE` revoke eder;
- yalnız ihtiyacı olan service role'a exact signature `GRANT EXECUTE` verir;
- runtime role'a yeni table üzerinde doğrudan `SELECT/INSERT/UPDATE/DELETE`
  vermez.

DB HMAC secretını bilmeyeceği için caller tokenının kriptografik doğruluğunu
yeniden hesaplayamaz. Güven sınırı, trusted PII/indexer service identity +
least-privilege RPC + complete manifest/cardinality/revision validation'dır.
Compromised generic browser veya public API key bu RPC'ye ulaşamaz.

### 6.4 Estimate ve boolean AST semantiği

SQL matcher her contact için:

- `eq`: aynı field için token setinden en az bir readable version eşleşmesi;
- `in`: value veya key-version tokenlarından en az biri;
- `exists`: aynı field için en az bir readable presence tokenı;
- `and/or/not`: yalnız desteklenen child node'ları üzerinde mevcut bounded
  depth/node limitleriyle değerlendirme;
- unsupported attribute operator: SQLSTATE `0A000`, asla sessiz false/zero değil.

Rotation sırasında eski ve yeni version eşleşmesi **OR**'dur. Bir contact'ın iki
version tokenı olması iki kez sayılmamalıdır; count `contact_id` üzerinden tekil
olur. Query planı bir milyon contact'ta sequential ciphertext decrypt yapamaz.

## 7. Write-path entegrasyon planı

### 7.1 Manual contact create/update

1. Tenant'ın active custom-field definition snapshot'ı server-side yüklenir.
2. Her supplied attribute exact definition type'a göre canonicalize edilir.
3. Unknown/retired field, type mismatch ve ambiguous Unicode stable, PII-siz
   error code ile reddedilir.
4. Aynı plaintext input mevcut protector tarafından AEAD ciphertext'e çevrilir;
   blind-index service write material üretir.
5. Token material üretildikten hemen sonra her canonical value `Close`/`Destroy`
   ile silinir; goroutine, retry closure veya async queue'ya taşınmaz.
6. Contact ciphertext, `attributes_version` ve tüm field tokenları aynı tenant
   transaction'ında yazılır.
7. Tek token insert'i bile başarısızsa contact mutation ve idempotency response
   birlikte rollback olur.

Bugünkü `ProtectContact` -> `CreateContact` ayrımı tek başına bu atomikliği
sağlamaz. Storage hazır olmadan `ProtectedContact`a “index generated=true” gibi
bir bayrak eklemek veya token insert'i post-commit side effect yapmak yasaktır.

### 7.2 CSV/XLSX import ve duplicate update

1. Job başında field-definition revision kaydedilir; her batch başlamadan key
   ring state doğrulanır.
2. Mapping'deki her custom value typed canonicalize edilir. Hatalar raw değer
   yerine `invalid_custom_field_text|number|boolean|date|enum` gibi code üretir.
3. Encrypt + equality/existence material satır belleğinde kısa ömürlüdür.
4. Contact upsert ve exact token replacement aynı mevcut DB transaction'ında
   gerçekleşir.
5. `DuplicateUpdate` eski ama yeni mapping'de bulunmayan field tokenlarını da
   kaldırır; stale equality token bırakamaz.
6. Rotation ortasında her committed row, transaction başında görülen valid
   write key setinin tamamını taşır. Eksik version partial success değildir.

### 7.3 Delete, field retirement ve KVKK

- Contact soft-delete/anonymize token satırlarını aynı transaction'da siler.
- Custom field `retired` olduktan sonra yeni query/version oluşturulamaz.
- Retention/erasure worker ciphertext ile ilgili tokenları aynı evidence-linked
  operation'da kaldırır.
- Blind token, KVKK bakımından otomatik anonim veri varsayılmaz; aynı retention
  ve access-control kapsamındadır.

### 7.4 Campaign snapshot/expansion

- Segment estimate ve recipient selection önce token indexinde yapılır.
- Yalnız eşleşen bounded batch'in ciphertext'i template rendering için trusted
  materializer'a gider.
- Snapshot, segment version, structural AST hash, token manifest hash,
  canonicalization version ve accepted keyset fingerprint'i bağlar.
- Backfill/rotation yüzünden keyset değişirse aynı campaign snapshot silently
  yeniden yorumlanmaz; yeni preview/snapshot gerekir veya recorded read set
  deterministic uygulanır.

## 8. Zero-downtime key rotation ve backfill

Proje sıcak-yedek mimarisindedir. Backfill ve rotation state mutation yalnız
fenced primary'de çalışır; standby secret readiness ve replication doğrular,
ikinci aktif writer olmaz.

| Aşama | Write set | Read set | Zorunlu kanıt |
|---|---|---|---|
| Stable K | K | K | coverage ve key-provider health |
| Prepare K+1 | K | K | iki sitede K+1 secret/HSM handle preflight; DB'de secret yok |
| Dual-write/backfill | K, K+1 | K, K+1 | fenced primary, bounded checkpoint, retry-idempotency |
| Verify | K, K+1 | K, K+1 | tenant+field bazında expected/indexed version count, sampled recompute |
| Read cutover | K+1 | K, K+1 | yeni write coverage, query parity, rollback window |
| Retire K | K+1 | K+1 | eski token cleanup, K destroy evidence, no active snapshot dependency |

Backfill kuralları:

- Cursor `(tenant_id, contact_id)` keyset pagination kullanır; offset yok.
- Batch en çok 1.000 contact ve bounded ciphertext byte budget taşır.
- Claim lease; deployment epoch, site ID ve fencing stage doğrular.
- Decrypt/canonicalize yalnız trusted worker belleğinde yapılır; raw value hiçbir
  job row, error, log, metric label, trace veya evidence JSON'una girmez.
- Apply, `attributes_version` değişmediyse target token setini idempotent upsert
  eder. Version değiştiyse row requeue olur; stale token yazılmaz.
- Coverage yalnız aggregate count/hash içerir. HMAC key, canonical value ve
  token örneği evidence'a konmaz.
- Failover öncesi candidate site active+previous key handle'larını resolve eder.
  Promotion fence değişince eski primary lease'leri apply/finalize edemez.

Canonicalization kuralı değişiyorsa key version aynı bırakılamaz. Yeni
canonicalization version da token domainine girer ve aynı dual-read/backfill
akışı uygulanır.

## 9. Tehdit modeli ve bilinen equality leakage

| Tehdit | Kontrol | Kalan risk |
|---|---|---|
| DB dump ile plaintext değer görme | Secret DB dışında; HMAC-SHA-256 | Düşük entropili alanlarda yetkili online oracle riski |
| Tenantlar arası korelasyon | Tenant-scoped key + payload tenant/deployment binding | Aynı tenant+field içi frequency görünür |
| Field/type substitution | Immutable field UUID+key+type domain binding | Compromised trusted indexer yanlış manifest sunabilir; RPC cardinality/revision kontrolü gerekir |
| Prefix/range talebi | Compiler ve SQL `0A000` fail-closed | Product bu sorguları sunamaz |
| Token/browser sızıntısı | No JSON/fmt; RPC-only tables; projection yok | DB-operatörü token dağılımını görebilir |
| Stale token | Atomic exact replacement + attributes version | Uygulama entegrasyon bug'ı; attack/concurrency test şart |
| Rotation partial write | Bounded key ring, dual-write, coverage gate | KMS outage write availability'yi fail-closed etkiler |
| Estimate enumeration | Permission, rate limit, audit, minimum cohort/rounding policy | İş gereği count bilgisi yine leakage'dir |

Blind index encryption değildir. Equality ve presence şunları sızdırır:

- aynı tenant+field+version içinde hangi contactların aynı değere sahip olduğu;
- field presence dağılımı;
- boolean/enum frekansı;
- authorized estimate endpoint'i üzerinden üyelik/count oracle sinyali;
- rotation sırasında hangi key versionların henüz backfill edilmediği.

Bu nedenle token tabloları “PII değil” diye sınıflandırılmaz; encrypted/sensitive
derived data olarak tutulur. Metrics yalnız aggregate job count/latency ve
non-PII error code taşır; tenant/field/value/token label olmaz.

## 10. Zorunlu SQL/RLS/attack/concurrency testleri

055 kabul edilmeden önce fresh PostgreSQL 17 üzerinde en az şu testler eklenir:

1. Her yeni table için RLS enabled + forced doğrulaması.
2. Tenant A'nın contact, field, segment ve tokenı tenant B FK/join/RPC'sinde
   kullanılamaz.
3. Deployment mismatch aynı tenant UUID ile bile reddedilir.
4. `anon`, `authenticated`, `service_role`, browser principal ve gereksiz
   service role doğrudan token table okuyamaz/yazamaz.
5. Owner role, tenant/deployment GUC yokken sıfır row görür ve write edemez.
6. Caller forged `tenant_id`, `field_id`, `data_type`, key version, token kind,
   token length, canonicalization version ve incomplete manifest ile RPC'yi
   geçemez.
7. `search_path` shadow object/function saldırısı sonuç vermez.
8. Security-definer owner `NOLOGIN`, `NOBYPASSRLS`; migration owner runtime role
   değildir.
9. Concurrent contact update ile backfill eski `attributes_version` tokenı
   yazamaz.
10. Duplicate import update exact replacement yapar; removed field stale tokenı
    kalmaz.
11. Dual-read eski+yeni tokenı olan contactı bir kez sayar.
12. Backfill apply replay aynı sonucu verir; yanlış epoch/site/expired lease
    reddedilir.
13. Prefix/contains/range/neq hem API compiler'da hem SQL'de fail-closed kalır.
14. Segment v2 projection ve audit/outbox/event payload'larında plaintext/token
    bulunmaz.
15. Query planı hedef composite indexi kullanır; 1 milyon sentetik contact
    acceptance profili sequential decrypt veya sınırsız heap yapmaz.
16. Backup/restore ve hot-standby promotion sonrası key metadata/token coverage
    korunur; secret backup içine girmez.

Migration release-integrity hash'i, RLS attack testi, Go race/vet, contract
validation ve fresh-volume upgrade testi aynı CI gate'e bağlanır.

## 11. Uygulama sırası ve bitiş kriteri

Onaydan sonra diğer AI şu sırayı izlemelidir:

1. 055'i yalnız additive migration olarak yaz; 001–052 ve ayrı onay bekleyen
   053/054 dosyalarını değiştirme.
2. RLS/composite FK/revoke/grant/security-definer attack testlerini önce yaz ve
   fresh isolated DB'de kırmızı gör.
3. Key metadata, blind-index, predicate-token ve backfill tablolarını ekle.
4. Token alabilen ama plaintext alamayan exact RPC yüzeylerini ekle.
5. Trusted key-provider composition'ı ve primary fencing'i bağla; secretı DB,
   Compose config çıktısı veya Helm manifestine gömme.
6. Manual create/update ve import upsert'i atomik exact replacement'a geçir.
7. Plaintext içermeyen segment v2 compiler/repository/HTTP projection'ını ekle;
   v1 attribute AST'yi reddet.
8. Estimate ve async campaign recipient selection'ı token join'ine geçir.
9. Bounded rotation/backfill worker'ı ekle; dual-read parity ve failover
   evidence testlerini tamamla.
10. Frontend yalnız desteklenen operatorları gösterir; backend doğrulaması yine
    zorunludur.
11. Fresh `make test-rls`, full Go race/vet, frontend test/typecheck/build,
    contract, security ve million-contact load gate'lerini geçir.
12. Capability matrix/rehber ancak gerçek DB smoke ve evidence sonrası
    “implemented” olarak güncellenir.

Bitiş kriteri yalnız unit test değildir. Manual create, CSV/XLSX insert/update,
contact delete/anonymize, segment create/version/estimate, one-million async
selection, K->K+1 rotation, interrupted backfill resume, sıcak-yedek promotion
ve cross-tenant attack matrisi aynı çözümde kanıtlanmalıdır.

## 12. Gereken exact güvenlik onayı

Aşağıdaki cümle kullanıcı tarafından **birebir** verilmeden migration 055,
table/RPC/role/grant veya production wiring eklenmemelidir:

> **055 migration’ında tenant+field+typed canonical value bound versioned HMAC blind-index tablolarını, FORCE RLS ve composite tenant FK’lerini, atomic contact/import index write ile plaintext içermeyen segment v2 equality/in/exists estimate SECURITY DEFINER RPC’lerini, least-privilege grant’lerini ve primary-only dual-read rotation/backfill yüzeylerini eklemeyi onaylıyorum.**

Bu cümle yalnız 055 kapsamını onaylar. Auth 022/025, customer/OTP 053, campaign
expansion 054, gerçek secret provisioning, dış servis credential'ı veya mevcut
production verisini geri döndürülemez biçimde değiştirme yetkisi vermez.

## 13. Mevcut doğrulama komutları

Migration-free paketin hedef doğrulamaları:

```bash
GOFLAGS=-mod=vendor go test -race ./internal/contacts/blindindex
GOFLAGS=-mod=vendor go vet ./internal/contacts/blindindex
```

Testler strict text/number/boolean/date/enum canonicalization, Unicode/locale
fail-closed davranışı, tenant/deployment/field/type/kind/key-version domain
separation, equality/in/exists materialı, bounded rotation state'leri,
unsupported predicate'ler, JSON/fmt redaction, provider-error sanitization,
concurrent use ve key destruction sınırlarını kapsar.
