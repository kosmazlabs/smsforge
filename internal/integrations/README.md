# Deterministic integration fakes

**Evidence snapshot:** 2026-08-26

This tree contains production-code ports and local/CI fake implementations. A fake is
constructed only for `local`, `ci`, or `test`; every other environment fails closed.
The fakes perform no network call and never turn fake invoices, payments, signatures,
registry records, KEP messages, consent decisions, or SMS submissions into a real
external side effect.

| Package | Port / fake | Deterministic coverage |
|---|---|---|
| `provider` | `ProviderAdapter` / `MockProvider` | PAD-01–PAD-15, quote boundaries, submit ambiguity, DLR/MO, throttle and duplicate callbacks |
| `media` | `MediaAdapter` / `Fake` | audio/video/audio_video, SIP 1PCC/3PCC/WebRTC, RTP+RTCP, SRTP profiles, create ambiguity, event dedupe and quality/CDR separation |
| `media/dmdprofile` | fail-closed profile resolver; no adapter or I/O | `REQ-MEDIA-DMD-001` exact closed meaning/profile selection, local-only Demo gate and production live-acceptance identifier gate |
| `iys` | `ConsentAdapter` / `FakeIYS` | ONAY, RET, miss, timeout, stale cursor, duplicate change and RET-over-ONAY |
| `kep` | `KepAdapter` / `FakeKEP` | inbox/outbox, dedupe, delayed receipt, outage and quarantined malformed attachment |
| `esign` | `SignatureAdapter` / `FakeESign` | valid, expired, revoked, signer mismatch, TSA/OCSP outage and challenge replay |
| `payment` | `PaymentAdapter` / `FakePayment` | 3DS success/failure, ambiguous timeout, duplicate callback, refund and exact amount/currency mismatch |
| `invoice` | `InvoiceAdapter` / `FakeInvoice` | draft/test issue, duplicate callback, rejection, cancellation and document hash mismatch |
| `registry` | `RegistryAdapter` / `FakeRegistry` | company match/mismatch, unavailable, stale and malformed responses |

Every side-effecting request carries `RequestMeta.IdempotencyKey` and a canonical
SHA-256 request hash. Same key/hash returns the first semantic result. Same key with a
different hash returns `idempotency_conflict`. An after-commit timeout returns an
ambiguous error once; replay returns the committed semantic result so reconciliation
can prove that no second external effect was created.

Call traces contain only the allowlisted contract fields. Test fixtures must use
synthetic tokens and encrypted/object references; never put a full MSISDN, message
body, OTP, TCKN, KEP content, document bytes, card data or secret in these packages.

The DMD requirements are deliberately separate. `REQ-MEDIA-DMD-001` is customer
term discovery and exact profile selection; `REQ-MEDIA-DMD-RTP-001` is the
positive audio/video delivery flow after that selection. `media/dmdprofile`
implements only the first boundary. Its identifier-only route result does not
perform orchestration, authorize an effect, implement DMG/XMS, or satisfy the
second requirement.

`media/localnet.Run` is an explicit local/CI-only same-process fixture with
exact-loopback mTLS SIP/SDP and bidirectional audio/video SRTP/SRTCP. The
standalone `make smoke-local-media-network` runner also passed on 2026-08-26:
its offerer and answerer are separate processes, containers and network
namespaces on an internal no-host-port network. Both endpoints still use Pion,
and their signaling is a direct two-party SIP offer/answer—not an XMS 1PCC or
3PCC proof.

`make test-libsrtp-interop` independently passed Pion-to-Cisco-libSRTP crypto
interop in separate processes inside the same container over a pipe. It is not
UDP or network-namespace interoperability. Neither standalone fixture is the
no-network `Fake`, part of the normal `core|full` stack, a production media
runtime, a decodable video codec, an independent UDP peer, a live Dialogic
system, or a DMD-triggered media E2E.

## Runtime and ownership guardrails

| Condition | Fake constructor result |
|---|---|
| `local`, `ci`, explicitly isolated `test` | Allowed with a non-nil deterministic clock/ID source and known scenario |
| `staging`, `production-primary`, `production-dr`, `restore` | `ErrFakeAdapterForbidden`; no adapter instance is returned |
| Empty/unknown environment or scenario | Fail closed with no adapter instance |
| Same tenant/key and same request hash | First semantic result is replayed |
| Same tenant/key and different request hash | Typed `idempotency_conflict` |
| Same caller key in another tenant | Separate idempotency namespace; no cross-tenant replay |
| Timeout after committed fake effect | First response is ambiguous; replay exposes the one committed result |

The fake boundary translates external behaviour only. It does not bypass or implement
tenant membership, permission, compliance, ledger, message state, epoch persistence,
outbox/inbox, audit or legal go-live gates. Those remain application/domain
responsibilities and must be executed before/around the same port used by a real
adapter. `MockProvider` additionally enforces the supplied current deployment epoch.

The deterministic fake boundaries make no network call and import no logger;
the explicitly separate localnet evidence fixture is the intentional exception
that opens local sockets. Callback fixtures expose event identity, tokens,
hashes and encrypted/object references only. `FakeInvoice` always returns
`Fiscal=false`, `LegalEffect=false` and `NON-FISCAL TEST/DRAFT MATERIAL`.

## Verification

Run with the pinned repository toolchain:

```sh
go test -count=1 ./internal/integrations/...
go vet ./internal/integrations/...
go test -race -count=1 ./internal/integrations/...

# From the repository root; standalone and not part of core/full.
make prepare-local PROFILE=test
make smoke-local-media-network
make test-libsrtp-interop
```
