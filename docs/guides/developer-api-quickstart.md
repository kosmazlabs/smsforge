# Developer API & SMPP Quickstart

This guide shows how to authenticate against SMSForge's REST API (`message-api` / `control-api`), preview encoding and segments, submit idempotent SMS messages, and connect over SMPP v3.4.

## 1. Authentication

SMSForge supports two credential surfaces:
- **API Keys (`X-API-Key: smsk_v1_...`)** — Service-account keys scoped to `tenant.read`, `message.read`, and (when authorized) `message.send`. Each key is bound to an explicit CIDR allowlist and expiration window (`<= 90` days).
- **User Sessions / ES256 JWT (`Authorization: Bearer ...` or `HttpOnly` BFF cookies)** — Used by the Web Console and control-plane endpoints (`/v1/campaigns`, `/v1/developer/api-keys`, etc.).

In local Quickstart (`APP_ENV=local`), generate a send-authorized API key for the seeded `demo-api-sender` service account:

```bash
API_KEY="$(docker compose --progress quiet run --rm --no-deps -T smsforge-cli create-api-key --send)"
```

Read-only keys (`tenant.read`, `message.read`) can also be created and revoked directly from the Web Console under **Developers → API Keys**.

## 2. Preview Encoding & Segment Count

```bash
curl -sS -X POST http://localhost:8080/v1/messages/preview \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "brand_id": "80000000-0000-4000-8000-000000000001",
    "header_id": "81000000-0000-4000-8000-000000000001",
    "message_class": "transactional",
    "body": "Your SMSForge verification code is 482910.",
    "recipients": [
      { "msisdn": "+15550100100" }
    ]
  }'
```

## 3. Submit an Idempotent Transactional SMS

Always include a unique `Idempotency-Key` header. Re-submitting the same key with the exact same payload replays the original response; re-using a key with a different payload returns `409 idempotency_conflict`.

```bash
curl -sS -X POST http://localhost:8080/v1/messages \
  -H "X-API-Key: $API_KEY" \
  -H "Idempotency-Key: <UNIQUE_REQUEST_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "brand_id": "80000000-0000-4000-8000-000000000001",
    "header_id": "81000000-0000-4000-8000-000000000001",
    "message_class": "transactional",
    "body": "Order #84920 has shipped and arrives tomorrow.",
    "duplicate_policy": "prefer_no_duplicate",
    "recipients": [
      { "msisdn": "+15550100100" }
    ]
  }'
```

- HTTP `202` confirms durable acceptance and outbox commit (not carrier delivery).
- Poll status via `GET /v1/messages/{message_id}` and `GET /v1/messages/{message_id}/events` with `X-API-Key: $API_KEY`, or configure signed webhooks (`contracts/webhooks/customer-webhook.v1.schema.json`).

## 4. SMPP v3.4 Server

`smpp-server` listens on `localhost:2775` in Quickstart (`SMPP_ALLOW_PLAINTEXT=true` locally; TLS is mandatory in production). Supported operations: `bind_transmitter`, `bind_receiver`, `bind_transceiver`, `enquire_link`, `submit_sm`, and `deliver_sm` (DLR / inbound MO push).

## 5. Contracts

Full OpenAPI 3.1, AsyncAPI 3.0, and signed webhook schemas live under [`contracts/`](../../contracts/). Before production launch, complete the [Production Readiness Checklist](release-handover-checklist.md).
