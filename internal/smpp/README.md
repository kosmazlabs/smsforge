# Customer SMPP boundary

`internal/smpp` is the complete transport adapter for customer-originated SMPP
3.4 traffic. It calls the same durable message application service as
`POST /v1/messages`; it does not contain an alternate consent, quote, balance,
sender-authorization, encryption, or persistence path.

## Network and TLS contract

- Staging and production require a certificate/key and TLS. Plain TCP is
  accepted only when `APP_ENV=local|ci` **and**
  `SMPP_ALLOW_PLAINTEXT=true` is explicitly configured.
- The server uses the source IP from the TCP socket. It deliberately does not
  parse `X-Forwarded-For` or an untrusted PROXY header. A load balancer must
  preserve the client address at the network layer; otherwise its address must
  be the reviewed allowlist address and per-customer source-IP authorization is
  unavailable/fail-closed.
- PDU length is checked before allocation (64 KiB hard ceiling, configurable
  lower), partial-PDU reads have a deadline, and the connection/window counts
  bound concurrent work.
- Shutdown removes readiness, stops accepts, drains bounded application work,
  closes remaining sockets at the drain deadline, and releases database bind
  leases. A process is not ready until its TCP/TLS listener and database are
  ready.

## Authentication and authorization

`system_id` is deployment-unique. The database stores only a cost-bounded
bcrypt hash. Unknown IDs are compared against a random sentinel hash, and
failures are rate-limited by `SHA-256(system_id) + source IP`; responses never
distinguish unknown ID, bad password, IP denial, inactive principal, expiry,
lockout, or max-bind exhaustion.

Every successful bind creates a short, renewable row containing deployment,
tenant, service principal, credential, mode, connection UUID, source IP and
expiry. Submit and delivery-receipt RPCs require that exact live lease plus the
transaction-local deployment/tenant/actor/request context. Runtime access is
limited to `svc_ingest` function execution; it has no credential, failure,
lease, submission, or receipt table grants. Supabase browser roles and
`service_role` have neither table nor function access.

## Supported protocol surface

- `bind_transmitter` and `bind_transceiver` (interface version 3.4+)
- `submit_sm` with GSM 03.38/default or UCS-2 bodies; bounded
  `message_payload` and `user_message_reference` TLVs
- service type: empty = conservative `commercial`, `trx` = transactional,
  `otp` = one-time-password
- server/client `enquire_link`, `unbind`, sequence validation, in-flight window
  and token-bucket TPS enforcement
- `deliver_sm` terminal delivery receipts for transceiver binds, with durable
  claim/ack/nack leases, retry and event deduplication

UDH/concatenated client PDUs, scheduled delivery and replace-if-present are
rejected. A client can send a complete long body through bounded
`message_payload`; the canonical SMS encoder still decides segmentation.

The server never logs system IDs, passwords, source/destination addresses, body
text, or delivery payloads. Logs contain only generated connection IDs and a
closed set of reason codes.

## Listener environment

Required shared variables include `DEPLOYMENT_ID` and `DATABASE_URL`. SMPP
specific variables are:

- `SMPP_ADDR` (default `:2775`)
- `SMPP_TLS_CERT_FILE`, `SMPP_TLS_KEY_FILE`
- `SMPP_ALLOW_PLAINTEXT`
- `SMPP_MAX_PDU_BYTES`, `SMPP_MAX_CONNECTIONS`
- `SMPP_READ_TIMEOUT`, `SMPP_WRITE_TIMEOUT`, `SMPP_IDLE_TIMEOUT`
- `SMPP_ENQUIRE_INTERVAL`, `SMPP_ENQUIRE_TIMEOUT`
- `SMPP_BIND_LEASE_REFRESH`, `SMPP_DELIVERY_POLL`
- `SMPP_OPERATION_TIMEOUT`, `SMPP_DRAIN_TIMEOUT`

The deployable command uses `app.MainWithBuilder` and a `svc_ingest` database
identity. Local/CI can use the synthetic, no-real-send quote/balance/protection
ports for a complete offline acceptance path. Staging, restore, standby and
production reject startup unless authoritative consent, quote, balance and
protection ports are injected into `runtime.Ports`.

