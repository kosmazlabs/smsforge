> **Current migrations 076–077 and unified DMD T67 media-kind matrix
> (2026-08-31):**
> [`LOCAL-DMD-T67-UNIFIED-MEDIA-KIND-NETWORK-PARTIAL / PASS`](../docs/evidence/dmd-t67-unified-media-kind-network-local-2026-08-31.md).
> Exact v3 matrix `dmd-t67-unified-network-matrix-2c33aa383745ce1a`
> ran isolated audio/video/audio_video cases from source snapshot
> `71877339097d73692c28fc009fad7949242b1d01597f883f5c2b382311fe499a`;
> canonical JSON SHA-256 is
> `7d0fb23eb3617db5d61cf11bed3657f02abba4b82ebf09de45c61b00a3dc30f8`.
> All cases bind the `63/20260824007700/169` PostgreSQL authority chain to
> Redpanda, synthetic XMS lifecycle, playback and exact selected SRTP/SRTCP
> profiles, with zero run-scoped residue. Migration 077's user-approved
> authority widening and stale/spoofed-lifecycle risk remain bounded by exact
> parity, identity, lock, FORCE-RLS and attack/concurrency fences. This is
> test-only and not independent/live/vendor/durable/production evidence.
> The bounded current-source local diagnostic `make test-security` gate
> passes: root Gitleaks (two exact generated-contract source path exclusions),
> allowlist-free Edge Gitleaks and offline Trivy HIGH/CRITICAL library checks
> each report `exit/findings/coverage_warning=0/0/0`. `.local`, `.orig`,
> `.env*` and runtime/build artifacts are intentional exclusions. With no Git
> `HEAD`, this is not migration/RLS, release-candidate, SAST/DAST, OCI-image/
> IaC, live Supabase, pentest or production acceptance. T67/Phase 7A remains
> open.
>
> **Prior dated migrations 076–077 and unified DMD T67 audio network vertical
> (2026-08-31):**
> [`LOCAL-DMD-T67-UNIFIED-AUDIO-NETWORK-PARTIAL / PASS`](../docs/evidence/dmd-t67-unified-network-local-2026-08-31.md), exact run
> `media-network-f40c469f3f403432`. The source chain is
> `63/20260824007700/169`, with ordered checksum
> `sha256:06901b9438008f9cabdd690d5f36db2a226677a0c1d5fdb97e75ab539c6f70d2`.
> A fresh PostgreSQL 17.6 run applied all 63 migrations and passed the full
> SQL/RLS/attack/concurrency/lifecycle gate with `169/169 FORCE RLS`.
> Canonical readback:
> `{"result":"passed","run_id":"media-network-f40c469f3f403432","schema":"sms-platform.dmd-t67-unified-readback.v1","postgres_17_6":true,"production_ready":false,"final_cdr_claimed":false,"ice_turn_verified":false,"transaction_read_only":true,"live_dialogic_verified":false,"authoritative_readback_role":true,"dmd_session_xms_lifecycle_bound":true,"cdr_rows_absent_for_fixture_scope":true,"playback_grant_packet_completion_bound":true,"redpanda_consumers_observed_via_durable_state":true}`.
> Exact cleanup found zero run-scoped containers, networks, volumes, images and
> temporary directories. This is one synthetic local/CI **audio** vertical;
> final CDR, protected-object raw fetch/redemption, unified `video`/
> `audio_video`, live/vendor/customer Dialogic, production, billing, ICE/TURN,
> legal and customer acceptance remain false/open.
>
> **Prior dated migration 075 completed-playback final-CDR authority
> (2026-08-31):**
> The then-current source chain was `61` migrations/high-water `20260824007500`, with
> `169/169 FORCE RLS` application tables across 12 schemas and ordered checksum
> `sha256:d14eb7ceace4f0fd0106020e75a1ba871b5a91fdc35a2079726add8c4f80354a`.
> Migration 075 adds `media.playback_final_cdr_authorizations` and
> `media.apply_completed_playback_final_cdr_v1`; its SHA-256 is
> `2450654ffd658cd860ea36b2712f8bdfdae02035af4a4dc4353798183e6d2cbc`.
> Exact Full9 matrix
> `dmd-playback-durable-network-matrix-f3f5eae8674a0895` exited `0`/PASS;
> see the
> [bounded evidence](../docs/evidence/playback-final-cdr-authority-local-2026-08-31.md).
> This proves local DB/Go authority only, not authenticated vendor CDR ingress,
> billing/charging, live Dialogic, production or unified T67.
>
> **Prior dated migration 074 pg_net runtime/lifecycle boundary (2026-08-30):**
> The local chain is 60 migrations/high-water `20260824007400`, 168
> FORCE-RLS application tables and ordered checksum
> `sha256:7d2b89293b27d5c307077a34e641b2a91712b5a82adbd7a5ce6d4c0870c048ed`.
> Migration 074 removes PUBLIC/runtime pg_net schema/function/queue/sequence
> access and installs a persistent event-trigger hardener without installing
> pg_net. A drifted late create fails atomically; a reviewed late create is
> hardened inside `ddl_command_end`. Migration SHA-256 is
> `aa3307b4fb18ee7029fe17ac55490785c055d950dc7e4b14d811fbf0c5b56437`.
> This closes a local privilege/lifecycle boundary, not external webhook,
> network, HA or production acceptance.
>
> **Migration 073 warm-standby readiness-role record (2026-08-30):** Migration
> `20260824007300_warm_standby_readiness_role.sql` advances the local chain to
> its then-current 59 migrations/high-water `20260824007300` and 168 FORCE-RLS application
> tables. It defines the NOLOGIN/NOINHERIT `svc_standby_readiness` role with no
> application table, sequence or general RPC privileges; its only runtime
> grant is `USAGE` on `platform` plus `EXECUTE` on the fixed-shape
> `platform.runtime_integrity()` function. Migration postconditions and the
> SQL attack suite reject dangerous role attributes, unexpected membership
> edges, direct data access, API RPC use and DDL. The ordered-chain checksum is
> `sha256:0df7788c59e2478a7de38671a834fad039a11825caf724d91a486ea0be0724a2`;
> the 073 migration-file SHA-256 is
> `33fbf5b246bccf1a517f036e7291b6366fc5ce0384b5be1f8b54e17f1b415cea`.
> This is a least-privilege readiness boundary, not physical-replication,
> fencing, failover/failback or measured RPO/RTO evidence.
>
> **Migration 072 Dialogic customer-authority v2 schema record (2026-08-30):**
> Migration `20260824007200_dialogic_customer_authority_v2_high_water.sql`
> advances the local chain to 58 migrations/high-water `20260824007200` and
> 168 FORCE-RLS application tables. Its RPC-only owner_media table stores only
> opaque deployment/scope SHA-256 values, sequence, snapshot UUID,
> complete-envelope SHA-256, closed record-kind/use metadata and timestamps;
> it stores no raw customer/deployment/site IDs, packages, keys or signatures.
> One transaction-local deployment/service-actor-bound `json` RPC validates
> the exact duplicate-aware shape and atomically commits-or-matches one
> revocation plus all eight closed decision uses in deterministic scope order.
> Real PostgreSQL 17.6 attack and bounded two-session tests passed exact
> concurrent genesis replay, conflicting genesis and linked advance with one
> complete nine-row winner, loser SQLSTATE `23514`, no mixed/partial state and
> deadlock delta zero. The ordered-chain checksum is
> `sha256:172b027e004db79b74333cb23f74964bcf0ee7863883fe866ae386d10cab531e`;
> the 072 migration-file SHA-256 is
> `b83ff27e01c2d2076e82ee159c821a3214a9aa2ed94dbd3cd3c6f9325a19519d`.
> This is local schema/runtime evidence; it does not establish real customer
> packages, live Dialogic integration, production HA or operational acceptance.
>
> **Frozen Migration 071 protected-object gateway schema record (2026-08-30):**
> Migration `20260824007100_media_protected_object_gateway.sql` advances the
> local chain to 57 migrations/high-water `20260824007100` and 167 FORCE-RLS
> application tables. It adds the RPC-only `media.protected_object_fetches`
> journal and the NOLOGIN/NOBYPASSRLS `svc_media_object_gateway` role. The
> ordered-chain checksum is
> `sha256:098ac7c4e61a70141e9428f8a8856f93618c7b7ef715b5fbd373c2277a98ea03`;
> the 071 migration-file SHA-256 is
> `ff8501d5e28f1ede2e073dc56ceaab71d400a1388399c51f1835b4a6308de7f2`.
> This frozen checkpoint predates 072 and does not establish live Dialogic
> receipt/playback or production-HA acceptance.
>
> **Frozen Migration 070 media assets/grants/playback schema record (2026-08-29):**
> Migration `20260824007000_media_assets_grants_playback.sql` advances the
> local chain to 56 migrations/high-water `20260824007000` and 166 FORCE-RLS
> application tables. Seven RPC-only media tables implement current-clean
> assets, bounded grants/accesses, durable playback and metadata-only HMAC
> key versions. Selectorless pin + exact-version v3 claim and key-free
> terminal recovery passed two clean PostgreSQL 17.6 full suites, including
> v4→v5 retire-lock concurrency and deadlock=0. See the
> [dated evidence](../docs/evidence/media-assets-grants-playback-local-2026-08-29.md).
> This frozen checkpoint predates 071 and does not establish live Dialogic,
> object-gateway, KMS or production acceptance.
>
> **Frozen Migration 069 media CDR finality schema record (2026-08-29):**
> Migration `20260824006900_media_cdr_finality_handoff.sql` advances the local
> chain to 55 migrations/high-water `20260824006900` and 159 FORCE-RLS
> application tables. Its two append-only tables are RPC-only and hold
> authority-bound CDR receipt/finality records with provisional, final and
> correction topology. Multiple independent final roots and branches remain
> visible; the database does not select a winner. Exact/semantic replay,
> conflict fences, transactional `media.cdr_received.v1`, strict billing/
> archive lookup/handoff, 256-record and 1 MiB caps, and legacy lock ordering
> passed on clean PostgreSQL 17.6; bounded 068→069 was 124 ms and deadlock=0.
> The Go ports reuse the caller-owned pool. This establishes neither a concrete
> authenticated Dialogic CDR source/profile nor billing/ledger mutation or
> charging authority. See the
> [dated evidence](../docs/evidence/media-cdr-finality-handoff-local-2026-08-29.md).
> This frozen checkpoint predates migrations 070–071 and does not cover
> production/HA/live acceptance.
>
> **Frozen Migration 068 media telemetry schema record (2026-08-29):**
> Migration `20260824006800_media_session_legs_quality_rtcp.sql` advances the
> local chain to 54 migrations and 157 FORCE-RLS application tables. Its eight
> media tables are RPC-only and store authority-supplied legs, authenticated
> session/leg quality and bounded RTCP summaries; raw media/network/CDR/billing
> material is excluded. Clean PostgreSQL 17.6, bounded 067→068 and concurrency
> passed. See
> [the dated evidence](../docs/evidence/media-session-telemetry-local-2026-08-29.md).
> This is local schema/runtime evidence, not live Dialogic/SRTCP or production
> acceptance.
>
# Supabase project assets

This directory contains the reviewed PostgreSQL 17 migrations, RLS tests, reference seed, and deterministic
development seed. The self-hosted runtime is based on the exact `self-hosted/v0.8.0` commit in `versions.lock`.
Supabase CLI local runtime is not the production stack.


## Faz 1 kapsamı

Bu dizin kontrol düzleminin ilk üretim sınıfı veri tabanı temelidir. Self-hosted runtime kökteki
`versions.lock` dosyasında sabitlenen Supabase sürümünü kullanır; Supabase CLI geliştirme kolaylığıdır,
production topolojisi değildir.

- `migrations/`: tek yönlü, sıralı ve transaction-safe migration'lar.
- `seeds/000_reference.sql`: production dahil tüm ortamlarda migration bağlantısıyla bir kez çalıştırılan
  izin ve sistem rolü kataloğu.
- `seeds/100_development.sql`: yalnız LOCAL/CI için üç sentetik tenant. Production'da yasaktır.
- `seeds/200_local_identities.sql`, `seeds/210_phase5_local_finance.sql` ve
  `seeds/300_local_compliance_campaign.sql` .. `seeds/400_local_finance_messaging.sql`: yalnız LOCAL/CI
  kimlik, compliance, campaign, finance ve messaging durum fixture'ları.
- `seeds/220_phase5_system_role_permissions.sql`: migration'lardan sonra oluşan 000 reference sistem
  rollerinde dar IAM permission-identity onarımını tamamlayan, tüm ortamlarda uygulanabilir idempotent
  sistem rolü uzlaştırması.
- `seeds/500_local_runtime_smoke.sql`: tenant A için TRY ledger ve gerçek webhook worker smoke akışını
  besleyen, sıralı ve mevcut 400 seed'ine dokunmayan additive LOCAL/CI fixture.
- `tests/000_schema_contract.sql`: sahiplik, FORCE RLS, grant ve API yüzeyi sözleşmesi.
- `tests/010_rls_isolation.sql`: tenant A/B, rol yükseltme, anon/grant ve negatif mutasyon matrisi.
- `tests/static-check.sh`: PostgreSQL ayağa kalkmadan çalışabilen SQL güvenlik kontrolleri.

## Değişmez güvenlik modeli

- `platform`, `iam`, `audit` ve `private` PostgREST exposed-schema listesine eklenmez. Yalnız `api` açılır.
- `anon` hiçbir uygulama şemasında `USAGE` almaz.
- `authenticated` yalnız `api.my_profile` view'ı ile üç salt-okunur RPC'yi çağırabilir; iç tablolarda
  grant'i yoktur.
- Her iç tablo `ENABLE ROW LEVEL SECURITY` ve `FORCE ROW LEVEL SECURITY` kullanır.
- `iam.has_permission` JWT'nin `auth.uid()` değeri dışında bir kullanıcı UUID'sini kabul etmez.
  Fonksiyon `SECURITY DEFINER`, boş `search_path` ve giriş yapamayan sabit owner ile çalışır.
- `app_authz_definer` ve `app_audit_definer` FORCE RLS özyinelemesini çözmek için dar kapsamlı
  `BYPASSRLS` rolleridir; `NOLOGIN`'dir ve uygulama bağlantısı olamaz. Tüm `svc_*` runtime rolleri
  `NOLOGIN`, `NOINHERIT` ve `NOBYPASSRLS`'dir.
- API anahtarının plaintext değeri DB'ye yazılmaz. Yalnız görünür prefix, uygulamanın Vault/KMS pepper'ı
  ile oluşturduğu 32-byte HMAC-SHA256 ve pepper sürümü saklanır.
- Tenant/deployment sahipliği değiştirilemez; custom rol ve membership tenant eşleşmesi tetikleyiciyle
  doğrulanır. Tenant parent değişimleri deployment-bazlı advisory lock ve recursive cycle kontrolünden geçer.

- Global sistem rol şablonlarının `tenant_id` değeri tasarım gereği NULL olduğu için tek bir composite FK
  hem global hem custom rolleri ifade edemez. Bu nedenle her membership normal `role_id` FK'sine ek olarak,
  DB trigger'ının rolden türettiği `role_tenant_id` değerini taşır; custom roller
  `(role_id, role_tenant_id) -> roles(id, tenant_id)` composite FK'siyle ikinci kez doğrulanır. Trigger
  NULL vererek composite kontrolü atlama girişimini de roldeki gerçek tenant değeriyle ezer.

- `audit.events` update/delete kabul etmez. Membership daveti, rol ve durum değişikliği PII içermeyen
  bir audit olayı üretir.

## UUID kuralı

PostgreSQL 17'de doğrulanmış yerleşik UUIDv7 üretimi varsayılmaz. Go uygulaması dışarıdan görünen
kimlikleri UUIDv7 olarak üretip migration'lardaki `uuid` kolonlarına verir. `gen_random_uuid()` yalnız
DB içi güvenli fallback'tir ve sıralı kimlik semantiği taşımaz. Migration'lar kırılgan üçüncü taraf UUIDv7
extension'ı kurmaz.

## Uygulama sırası

Boş, resmi Supabase/PostgreSQL 17 veritabanında:

~~~bash
for file in supabase/migrations/*.sql; do
  psql -X --set=ON_ERROR_STOP=1 --file="$file"
done
psql -X --set=ON_ERROR_STOP=1 --file=supabase/seeds/000_reference.sql
psql -X --set=ON_ERROR_STOP=1 --file=supabase/seeds/220_phase5_system_role_permissions.sql
~~~

Lokal/CI fixture için referans seed'inden sonra ayrıca:

~~~bash
psql -X --set=ON_ERROR_STOP=1 --file=supabase/seeds/100_development.sql
~~~

Seed ve migration bağlantısı deployment secret yönetiminden gelir. URL/parola shell argümanına yazılmaz;
`PGSERVICE` + passfile veya `PGHOST/PGDATABASE/PGUSER/PGPASSFILE` kullanılır. Reference/dev seed'leri
doğrudan production pipeline'ına dahil edilmez. Compose local/CI akışında `deploy/compose/bin/apply-seeds.sh`
tüm seed'leri sıralı uygular ve `supabase_migrations.seed_history` içinde dosya adı + SHA-256 kilitler:
aynı checksum ikinci çalıştırmada atlanır, uygulanmış dosya değişmişse akış fail-closed durur. Eski seed'ler
tek-seferlik kalır; 220 seed independently idempotent ve exact drift assertions içerir, 500 seed ise
conflict-safe insert ve exact drift assertions içerir. Checksum ledger temiz reset/replay kanıtıdır ve
migration ledger'ından ayrıdır.

## IAM permission identity onarımı

`20260824005700_iam_permission_identity_repair.sql`, daha önce finance izinleri için kullanılmış
`...0501`/`...0502` kimliklerinin 051 migration'ında webhook izinlerine dönüştürülmesiyle oluşan kimlik
çakışmasını append-only olarak onarır. Migration önce 0501/0502'nin exact webhook metadata'sını ve yeni
kimliklerin boş olduğunu doğrular; ardından `finance.wallet.read` için `...0510`,
`finance.ledger.read` için `...0511` kimliğini kurar. Bounded tablo kilitleri altında known global system
rollerin bu iki finance read eşlemesini geri yükler, 051'in amaçlamadığı operator/auditor/viewer ve
finance/reporter/platform_finance webhook eşlemelerini kaldırır. Owner/admin webhook eşlemeleri ile tüm
tenant-specific/custom rol eşlemeleri korunur.

Fresh migration sırasındaki base tenant rolleri ancak `000_reference.sql` ile doğduğu için
`220_phase5_system_role_permissions.sql`, repaired finance read matrisini ve 051'in açıkça amaçladığı
owner/admin webhook eşlemelerini seed sonrasında exact biçimde tamamlar. Seed permission metadata driftinde
ve postcondition ihlalinde fail-closed durur; tekrar uygulama aynı sonucu üretir.

> **REVIEW-REQUIRED:** 015 ve 043 migration'larının base tenant admin/operator/auditor/viewer rol
> eşlemeleri de bu roller fresh migration anında henüz bulunmadığından uygulanmaz. Bu dar identity-repair
> dilimi yalnız çakışan iki finance read ve 051 webhook amacını düzeltir; `message.*` ile diğer Phase 5
> permission'larını genişleten ayrı bir system-role alignment, yetki matrisi sahibi onayı olmadan
> uygulanmamalıdır.

## Local TRY wallet ve webhook smoke sözleşmesi

`500_local_runtime_smoke.sql`, deployment `30000000-0000-4000-8000-000000000001` ve tenant A
`40000000-0000-4000-8000-00000000000a` sınırında aşağıdaki sentetik, sabit fixture'ları kurar:

- TRY wallet `91850000-0000-4000-8000-000000000001`; başlangıç bakiyesi 1.000.000 minor unit,
  yedi zorunlu ledger account'u `91851000-0000-4000-8000-000000000001` .. `0007`.
- Dış ödeme temsil etmeyen, dengeli top-up transaction `91852000-0000-4000-8000-000000000001`;
  payment-clearing debit posting `91853000-0000-4000-8000-000000000001` ve prepaid-liability credit
  posting `91853000-0000-4000-8000-000000000002`.
- Verified endpoint `91800000-0000-4000-8000-000000000002`, URL
  `http://127.0.0.1:18088/hooks/local-message`, site `30000000-0000-4000-8000-000000000002`, epoch `1`,
  subscriptions `message.delivered,message.failed,inbound.received` ve secret reference
  `secret://local/webhooks/tenant-a/message-flow-v1`.
- PII içermeyen customer event `91810000-0000-4000-8000-000000000001`, pending delivery
  `91820000-0000-4000-8000-000000000001` ve `webhooks.pending.v1` outbox/event
  `91830000-0000-4000-8000-000000000001`. Partition key tam olarak
  `40000000-0000-4000-8000-00000000000a:91800000-0000-4000-8000-000000000002`, payload ref
  `db://webhook-deliveries/91820000-0000-4000-8000-000000000001`, correlation ID
  `91840000-0000-4000-8000-000000000001` ve envelope `due_at` değeri
  `2026-01-01T07:31:00Z`'dir. Retry penceresinin eskimemesi için delivery `first_attempt_at`/
  `next_attempt_at` ile outbox `created_at`/`available_at` seed uygulanırken `statement_timestamp()` alır.

Bootstrap, secret byte'larını SQL'e veya log'a yazmadan
`deploy/compose/.local/webhook-secrets/d617983df00416e1361e3330774db064248b1876ac72456a55ba8139642f0566.secret`
dosyasını mode `0600` ile bir kez üretir; isim exact secret reference'ın lowercase SHA-256 değeridir. Dosya
dört LF satırıdır: `local-message-v1`, `2026-01-01T00:00:00Z`, `2099-01-01T00:00:00Z` ve random
standard-base64 32-byte key. Key değeri belgelenmez, seed'e taşınmaz ve bootstrap tekrarında korunur;
`rotate-local-secrets.sh` yeni random değer üretip eski dosyayı kaldırır.

Compose/runtime entegrasyonu bu dizini worker içinde salt-okunur bir absolute path'e mount edip
`WEBHOOK_SECRET_DIRECTORY` değerini o path'e, `WEBHOOK_ALLOW_LOCAL_HTTP_FIXTURE=true`,
`WEBHOOK_LOCAL_DEPLOYMENT_EPOCH=1` ve `EGRESS_ALLOWED_HOSTS=127.0.0.1` ayarlarını vermelidir. Loopback URL
nedeniyle receiver worker ile aynı network namespace içinde yalnız `127.0.0.1:18088` dinlemeli ve host'a
publish edilmemelidir. Seed bu wiring'i veya worker'ı başlatmaz. Başarılı HTTP 2xx smoke sonrasında delivery
`succeeded`/attempt `1` olmalı, lease/error alanları boşalmalı, tek success attempt + broker-event kanıtı
oluşmalı ve relay outbox satırını published işaretlemelidir. Dinamik smoke event'i doğrudan scheduler RPC'si
ile üretilmez: benzersiz ve PII içermeyen authenticated provider inbound callback ilk çağrıda `applied`, aynı
request tekrarında `replay` üretir; `apply_provider_inbound_v1` atomik olarak tek receipt/inbound row,
`inbound.received.v1` outbox ve bu endpoint için tek customer delivery/pending outbox oluşturur. Smoke bu
kayıtları read-only kanıt sorgusuyla bağlar ve aynı broker event replay'inin ikinci HTTP delivery üretmediğini
receiver count/hash üzerinden doğrular.

## Test

DB olmadan:

~~~bash
bash supabase/tests/static-check.sh
~~~

Migration ve reference seed uygulanmış izole test DB'sinde:

~~~bash
PGSERVICE=sms_test bash supabase/tests/run.sh
~~~

SQL testleri transaction sonunda `ROLLBACK` yapar. RLS testi iç tablolara yalnız test transaction'ı boyunca
geçici grant verir; böylece hem production grant yüzeyi hem de privilege yanlışlıkla genişletilirse RLS'nin
tenant izolasyonu ayrı ayrı kanıtlanır.

Migration'lar tekrar çalıştırılmak üzere yazılmamıştır. Değişiklik için yeni sıralı migration eklenir;
uygulanmış dosya düzenlenmez. Production migration öncesinde backup/restore noktası ve schema diff onayı
zorunludur.
