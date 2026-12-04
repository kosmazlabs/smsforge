import { describe, expect, it, vi } from "vitest";

import {
  ContractApiError,
  ContractClient,
  type MessageSubmissionRequest,
} from "./contract-client";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const OTHER_TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const BRAND_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";
const HEADER_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd0";
const TEMPLATE_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
const VERSION_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd2";
const SEGMENT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd3";
const CAMPAIGN_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd4";
const EXPANSION_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd5";
const SNAPSHOT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd6";

const request: MessageSubmissionRequest = {
  brand_id: BRAND_ID,
  header_id: HEADER_ID,
  message_class: "transactional",
  body: "Doğrulama bildirimi",
  recipients: [{ msisdn: "+905551112233" }],
  duplicate_policy: "prefer_no_duplicate",
};

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function snapshotExpansion(overrides: Readonly<Record<string, unknown>> = {}) {
  return {
    id: EXPANSION_ID, campaign_id: CAMPAIGN_ID, snapshot_id: SNAPSHOT_ID, segment_version_id: SEGMENT_ID,
    status: "running", material_hash: "a".repeat(64), scanned_count: 17, total_count: 15,
    eligible_count: 12, suppressed_count: 2, invalid_count: 1, attempt_count: 1,
    created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
    ...overrides,
  };
}

function suppression(overrides: Readonly<Record<string, unknown>> = {}) {
  return {
    id: VERSION_ID, reason_code: "manual_block", source: "manual",
    starts_at: "2026-08-24T20:00:00Z", status: "active",
    created_at: "2026-08-24T20:00:00Z",
    ...overrides,
  };
}

describe("ContractClient", () => {
  it("tenant header ve BFF CSRF değerini yalnız yetkili session'dan üretir", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://control.example/v1/messages");
      const headers = new Headers(init?.headers);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(headers.get("X-CSRF-Token")).toBe("csrf-token-from-auth-shell");
      expect(headers.get("Idempotency-Key")).toBe("phase6-idempotency-000001");
      expect(String(init?.body)).not.toContain(OTHER_TENANT_ID);
      return jsonResponse({
        batch_id: "018f4c2a-1b2c-7d8e-9f01-23456789abd1",
        accepted_count: 1,
        rejected_count: 0,
        estimated_total: { amount: "0.12", currency: "TRY" },
        items: [{ index: 0, status: "accepted" }],
      }, 202);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-token-from-auth-shell",
        permissions: ["messages.send"],
      },
      fetcher,
      newIdempotencyKey: () => "phase6-idempotency-000001",
    });

    const maliciousInput = { ...request, tenant_id: OTHER_TENANT_ID } as MessageSubmissionRequest;
    await expect(client.sendMessage(maliciousInput)).resolves.toMatchObject({ accepted_count: 1 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("platform admin çağrısında form/query tenant değeri kabul etmez", async () => {
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBeNull();
      expect(String(init?.body)).not.toContain(OTHER_TENANT_ID);
      return jsonResponse({
        review_id: "018f4c2a-1b2c-7d8e-9f01-23456789abd2",
        target_id: "018f4c2a-1b2c-7d8e-9f01-23456789abd4",
        request_id: "018f4c2a-1b2c-7d8e-9f01-23456789abd3",
        replayed: false,
        created_at: "2026-08-24T20:00:00Z",
      }, 201);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        selectedTenantId: TENANT_ID,
        credential: "bearer",
        permissions: ["platform.onboarding.review"],
        roles: ["platform_compliance"],
      },
      fetcher,
      newIdempotencyKey: () => "phase6-idempotency-000002",
    });
    await client.review("application", "018f4c2a-1b2c-7d8e-9f01-23456789abd4", {
      decision: "approve",
      reason_code: "evidence_verified",
      reason_text: "Delil iki kişi tarafından doğrulandı.",
      policy_version: "2026-08",
    });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("platform ops sayfasını tenant header üretmeden ve bounded cursor ile okur", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/v1/admin/ops/queues");
      expect(url.searchParams.get("limit")).toBe("25");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBeNull();
      return jsonResponse({ resource: "queues", items: [], next_cursor: "a".repeat(65) });
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { credential: "bearer", permissions: ["platform.queues.read"], roles: ["platform_operator"] },
      fetcher,
    });
    await expect(client.listPlatformOps("queues", { limit: 25 }))
      .resolves.toMatchObject({ resource: "queues", items: [] });
  });

  it("eksik server-derived tenant, geçersiz input ve büyük yanıtı fail-closed reddeder", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => new Response("{}", {
      status: 200,
      headers: { "Content-Type": "application/json", "Content-Length": "2000000" },
    }));
    const withoutTenant = new ContractClient({
      baseUrl: "https://control.example",
      session: { credential: "bearer", permissions: [], roles: ["platform_operator"] },
      fetcher,
    });
    await expect(withoutTenant.previewMessage(request)).rejects.toMatchObject({ status: 403 });
    expect(fetcher).not.toHaveBeenCalled();

    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: [] },
      fetcher,
    });
    await expect(client.previewMessage({ ...request, recipients: [{ msisdn: "javascript:alert(1)" }] }))
      .rejects.toBeInstanceOf(ContractApiError);
    expect(fetcher).not.toHaveBeenCalled();
    await expect(client.previewMessage(request)).rejects.toBeInstanceOf(ContractApiError);
  });

  it("backend hata gövdesindeki PII veya serbest metni Error.message içine taşımaz", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      error: {
        code: "policy_rejected",
        message: "secret +905551112233",
        request_id: "018f4c2a-1b2c-7d8e-9f01-23456789abd5",
        retryable: false,
      },
    }, 422));
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: [] },
      fetcher,
    });
    const error = await client.previewMessage(request).catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(ContractApiError);
    expect(String(error)).not.toContain("+905551112233");
    expect(error).toMatchObject({ code: "policy_rejected", retryable: false });
  });

  it("application state machine'de suspend kararını API'ye göndermeden reddeder", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        selectedTenantId: TENANT_ID,
        credential: "bearer",
        permissions: ["platform.onboarding.review"],
        roles: ["platform_compliance"],
      },
      fetcher,
    });
    await expect(client.review("application", BRAND_ID, {
      decision: "suspend",
      reason_code: "policy_hold",
      reason_text: "Geçici durdurma",
      policy_version: "2026-08",
    })).rejects.toMatchObject({ status: 400 });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("message read modelinde yalnız kapalı filtreleri ve server-derived tenant header'ını kullanır", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://control.example/v1/messages?limit=200&state=DELIVERED");
      expect(init?.method).toBe("GET");
      expect(init?.body).toBeUndefined();
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      return jsonResponse({
        items: [{
          id: "018f4c2a-1b2c-7d8e-9f01-23456789abd6",
          message_class: "transactional",
          state: "DELIVERED",
          state_version: 4,
          accepted_at: "2026-08-24T20:00:00Z",
          updated_at: "2026-08-24T20:01:00Z",
          terminal_at: "2026-08-24T20:01:00Z",
        }],
      });
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["messages.read"] },
      fetcher,
    });
    await expect(client.listMessages({ limit: 200, state: "DELIVERED" }))
      .resolves.toMatchObject({ items: [{ state: "DELIVERED" }] });
    await expect(client.listMessages({ cursor: "forged" }))
      .rejects.toMatchObject({ status: 400 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("şablon operasyonlarını exact path/body ile çağırır ve tenant/plaintext alanlarını yanıtta reddeder", async () => {
    const template = {
      id: TEMPLATE_ID,
      brand_id: BRAND_ID,
      name: "Bilgilendirme",
      message_class: "informational",
      status: "draft",
      current_version: 0,
      created_at: "2026-08-24T20:00:00Z",
      updated_at: "2026-08-24T20:00:00Z",
    };
    const calls: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      calls.push(`${init?.method} ${url.pathname}${url.search}`);
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname.endsWith("/versions")) {
        expect(JSON.parse(String(init?.body))).toEqual({
          body: "Merhaba {{ad}}",
          variable_schema: { ad: { type: "string" } },
          policy_version: "policy-2026-08",
        });
        return jsonResponse({
          id: VERSION_ID, template_id: TEMPLATE_ID, version: 1,
          policy_version: "policy-2026-08", review_status: "draft",
          created_at: "2026-08-24T20:01:00Z",
        }, 201);
      }
      if (init?.method === "POST") {
        expect(String(init.body)).not.toContain(OTHER_TENANT_ID);
        return jsonResponse(template, 201);
      }
      return jsonResponse({ items: [template] });
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["templates.read", "templates.manage"] },
      fetcher,
      newIdempotencyKey: () => "phase4-idempotency-template-001",
    });

    await expect(client.listTemplates({ limit: 50 })).resolves.toMatchObject({ items: [{ message_class: "informational" }] });
    await expect(client.createTemplate({
      brand_id: BRAND_ID, name: "Bilgilendirme", message_class: "informational",
      tenant_id: OTHER_TENANT_ID,
    } as never)).resolves.toMatchObject({ id: TEMPLATE_ID });
    await expect(client.createTemplateVersion(TEMPLATE_ID, {
      body: "Merhaba {{ad}}", variable_schema: { ad: { type: "string" } }, policy_version: "policy-2026-08",
    })).resolves.toMatchObject({ id: VERSION_ID });
    expect(calls).toEqual([
      "GET /v1/templates?limit=50",
      "POST /v1/templates",
      `POST /v1/templates/${TEMPLATE_ID}/versions`,
    ]);

    const leakingClient = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["templates.read"] },
      fetcher: async () => jsonResponse({ items: [{ ...template, body: "plaintext-secret" }] }),
    });
    await expect(leakingClient.listTemplates()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("şablon ayrıntısını istenen kimlik ve güncel sürüm ilişkisine exact bağlar", async () => {
    const detail = {
      id: TEMPLATE_ID, brand_id: BRAND_ID, name: "Canlı şablon",
      message_class: "transactional", status: "draft", current_version: 1,
      version: {
        id: VERSION_ID, template_id: TEMPLATE_ID, version: 1,
        message_class: "transactional", policy_version: "policy-2026-08",
        review_status: "submit", created_at: "2026-08-24T20:00:00Z",
      },
      created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
    };
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe(`https://control.example/v1/templates/${TEMPLATE_ID}`);
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      return jsonResponse(detail);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["templates.read"] },
      fetcher,
    });
    await expect(client.getTemplate(TEMPLATE_ID)).resolves.toMatchObject({
      id: TEMPLATE_ID, version: { id: VERSION_ID, review_status: "submit" },
    });

    const mismatchedClient = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["templates.read"] },
      fetcher: async () => jsonResponse({
        ...detail,
        current_version: 2,
      }),
    });
    await expect(mismatchedClient.getTemplate(TEMPLATE_ID)).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });

    const mismatchedIdentityClient = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["templates.read"] },
      fetcher: async () => jsonResponse({
        ...detail,
        id: OTHER_TENANT_ID,
      }),
    });
    await expect(mismatchedIdentityClient.getTemplate(TEMPLATE_ID)).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });
  });

  it("segment AST'sini sekiz seviye/128 düğüm ve allowlist alanlarla sınırlar", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe(`https://control.example/v1/segments/${SEGMENT_ID}/versions`);
      expect(JSON.parse(String(init?.body))).toEqual({ rule: { op: "in", field: "tag", values: ["vip", "active"] } });
      return jsonResponse({
        id: VERSION_ID, segment_id: SEGMENT_ID, version: 1,
        rule_ast: { op: "in", field: "tag", values: ["vip", "active"] },
        created_at: "2026-08-24T20:00:00Z",
      }, 201);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["segments.manage"] },
      fetcher,
      newIdempotencyKey: () => "phase4-idempotency-segment-001",
    });
    await expect(client.createSegmentVersion(SEGMENT_ID, {
      rule: { op: "in", field: "tag", values: ["vip", "active"] },
    })).resolves.toMatchObject({ version: 1 });
    await expect(client.createSegmentVersion(SEGMENT_ID, {
      rule: { op: "exists", field: "tenant_id" },
    })).rejects.toMatchObject({ status: 400 });
    await expect(client.createSegmentVersion(SEGMENT_ID, {
      rule: { op: "not", children: [{ op: "exists", field: "contact_id" }, { op: "exists", field: "list_id" }] },
    })).rejects.toMatchObject({ status: 400 });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("kampanya durum filtresi ve tüm control mutation path'lerini optimistic sürümle bağlar", async () => {
    const campaign = {
      id: CAMPAIGN_ID, brand_id: BRAND_ID, sender_header_id: HEADER_ID,
      template_version_id: VERSION_ID, authorization_session_id: TEMPLATE_ID,
      name: "Ağustos", message_class: "commercial", timezone: "Europe/Istanbul",
      state: "ready_for_review", review_required: true, requested_rate_tps: 100,
      version: 3, created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
    };
    const paths: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      paths.push(`${init?.method} ${url.pathname}${url.search}`);
      if (url.pathname.endsWith("/snapshot/finalize")) return jsonResponse({
        id: SEGMENT_ID, campaign_id: CAMPAIGN_ID, segment_version_id: SEGMENT_ID,
        template_version_id: VERSION_ID, policy_version: "p1", price_version: "r1",
        total_count: 10, eligible_count: 8, suppressed_count: 1, invalid_count: 1,
        finalized_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:00Z",
      }, 201);
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({
        id: SEGMENT_ID, campaign_id: CAMPAIGN_ID, segment_version_id: SEGMENT_ID,
        template_version_id: VERSION_ID, policy_version: "p1", price_version: "r1",
        total_count: 10, eligible_count: 8, suppressed_count: 1, invalid_count: 1,
        finalized_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:00Z",
      });
      if (url.pathname.endsWith("/test-send")) return jsonResponse({
        id: VERSION_ID, status: "accepted", created_at: "2026-08-24T20:00:00Z",
      }, 202);
      if (url.pathname === "/v1/campaigns" && init?.method === "GET") return jsonResponse({ items: [campaign] });
      if (init?.body !== undefined && url.pathname !== "/v1/campaigns") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        if (!url.pathname.endsWith("/test-send")) expect(body.expected_version).toBe(3);
      }
      return jsonResponse(campaign, init?.method === "POST" ? 200 : 200);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.read", "campaigns.manage", "campaigns.approve", "campaigns.test_send"] },
      fetcher,
      newIdempotencyKey: () => "phase4-idempotency-campaign-001",
    });
    await client.listCampaigns({ state: "ready_for_review" });
    await client.getCampaign(CAMPAIGN_ID);
    await client.getCampaignSnapshot(CAMPAIGN_ID);
    await client.finalizeCampaignSnapshot(CAMPAIGN_ID, { segment_version_id: SEGMENT_ID, expected_version: 3 });
    await client.submitCampaignReview(CAMPAIGN_ID, { expected_version: 3, reason_code: "review_ready", policy_version: "p1" });
    await client.approveCampaign(CAMPAIGN_ID, { expected_version: 3, reason_code: "approved", reason_text: "Dört göz kontrolü tamam." });
    await client.rejectCampaign(CAMPAIGN_ID, { expected_version: 3, reason_code: "rejected", reason_text: "Politika uyumsuzluğu." });
    await client.scheduleCampaign(CAMPAIGN_ID, { expected_version: 3, scheduled_at: "2026-08-25T09:00:00Z", send_window_start: "09:00", send_window_end: "20:00", reason_code: "scheduled" });
    await client.pauseCampaign(CAMPAIGN_ID, { expected_version: 3, reason_code: "operator_pause" });
    await client.resumeCampaign(CAMPAIGN_ID, { expected_version: 3, reason_code: "operator_resume" });
    await client.cancelCampaign(CAMPAIGN_ID, { expected_version: 3, reason_code: "operator_cancel" });
    await client.testSendCampaign(CAMPAIGN_ID, { recipient: "+905551112233", policy_version: "p1" });
    expect(paths).toContain("GET /v1/campaigns?state=ready_for_review");
    expect(paths).toContain(`POST /v1/campaigns/${CAMPAIGN_ID}/approve`);
    expect(paths).toContain(`POST /v1/campaigns/${CAMPAIGN_ID}/snapshot/finalize`);
    expect(paths).toContain(`POST /v1/campaigns/${CAMPAIGN_ID}/schedule`);
    expect(paths).toContain(`POST /v1/campaigns/${CAMPAIGN_ID}/test-send`);
  });

  it("snapshot expansion GET/enqueue/cancel uçlarını exact path, body ve güvenlik header'larına bağlar", async () => {
    const calls: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      calls.push(`${init?.method} ${url.pathname}`);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method === "GET") {
        expect(headers.has("Idempotency-Key")).toBe(false);
        expect(headers.has("X-CSRF-Token")).toBe(false);
        return jsonResponse(snapshotExpansion());
      }
      expect(headers.get("X-CSRF-Token")).toBe("csrf-expansion-shell-token");
      expect(headers.get("Idempotency-Key")).toBe("phase4-expansion-idem-001");
      if (url.pathname.endsWith("/cancel")) {
        expect(JSON.parse(String(init?.body))).toEqual({ reason_code: "operator_cancel" });
        return jsonResponse(snapshotExpansion({ status: "cancel_requested", cancellation_reason: "operator_cancel" }));
      }
      expect(JSON.parse(String(init?.body))).toEqual({ segment_version_id: SEGMENT_ID, expected_version: 3 });
      return jsonResponse(snapshotExpansion({
        status: "queued", scanned_count: 0, total_count: 0, eligible_count: 0,
        suppressed_count: 0, invalid_count: 0, attempt_count: 0,
      }), 202);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bff_session", csrfToken: "csrf-expansion-shell-token",
        permissions: ["campaigns.read", "campaigns.manage"],
      },
      fetcher,
      newIdempotencyKey: () => "phase4-expansion-idem-001",
    });

    await expect(client.getCampaignSnapshotExpansion(CAMPAIGN_ID)).resolves.toMatchObject({ status: "running" });
    await expect(client.enqueueCampaignSnapshotExpansion(CAMPAIGN_ID, {
      segment_version_id: SEGMENT_ID, expected_version: 3,
    })).resolves.toMatchObject({ status: "queued" });
    await expect(client.cancelCampaignSnapshotExpansion(CAMPAIGN_ID, EXPANSION_ID, {
      reason_code: "operator_cancel",
    })).resolves.toMatchObject({ status: "cancel_requested" });
    expect(calls).toEqual([
      `GET /v1/campaigns/${CAMPAIGN_ID}/snapshot/expansions`,
      `POST /v1/campaigns/${CAMPAIGN_ID}/snapshot/expansions`,
      `POST /v1/campaigns/${CAMPAIGN_ID}/snapshot/expansions/${EXPANSION_ID}/cancel`,
    ]);
  });

  it("snapshot expansion izin/CSRF/idempotency ve response identity ihlallerini fail-closed reddeder", async () => {
    const guardedFetcher = vi.fn<typeof fetch>();
    const withoutRead = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.manage"] },
      fetcher: guardedFetcher,
    });
    await expect(withoutRead.getCampaignSnapshotExpansion(CAMPAIGN_ID)).rejects.toMatchObject({ status: 403 });

    const withoutCSRF = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bff_session", permissions: ["campaigns.manage"] },
      fetcher: guardedFetcher,
    });
    await expect(withoutCSRF.enqueueCampaignSnapshotExpansion(CAMPAIGN_ID, {
      segment_version_id: SEGMENT_ID, expected_version: 3,
    })).rejects.toMatchObject({ status: 403 });

    const invalidIdempotency = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.manage"] },
      fetcher: guardedFetcher,
      newIdempotencyKey: () => "short",
    });
    await expect(invalidIdempotency.cancelCampaignSnapshotExpansion(CAMPAIGN_ID, EXPANSION_ID, {
      reason_code: "operator_cancel",
    })).rejects.toMatchObject({ status: 500, code: "invalid_response" });
    expect(guardedFetcher).not.toHaveBeenCalled();

    let mismatch: "campaign" | "segment" | "expansion" | "pii" = "campaign";
    const mismatchedClient = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.read", "campaigns.manage"],
      },
      fetcher: async () => jsonResponse(snapshotExpansion(
        mismatch === "campaign" ? { campaign_id: OTHER_TENANT_ID } :
          mismatch === "segment" ? { segment_version_id: OTHER_TENANT_ID } :
            mismatch === "expansion" ? { id: OTHER_TENANT_ID } : { recipient: "+905551112233" },
      )),
      newIdempotencyKey: () => "phase4-expansion-idem-002",
    });
    await expect(mismatchedClient.getCampaignSnapshotExpansion(CAMPAIGN_ID)).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });
    mismatch = "segment";
    await expect(mismatchedClient.enqueueCampaignSnapshotExpansion(CAMPAIGN_ID, {
      segment_version_id: SEGMENT_ID, expected_version: 3,
    })).rejects.toMatchObject({ status: 502, code: "invalid_response" });
    mismatch = "expansion";
    await expect(mismatchedClient.cancelCampaignSnapshotExpansion(CAMPAIGN_ID, EXPANSION_ID, {
      reason_code: "operator_cancel",
    })).rejects.toMatchObject({ status: 502, code: "invalid_response" });
    mismatch = "pii";
    await expect(mismatchedClient.getCampaignSnapshotExpansion(CAMPAIGN_ID)).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });
  });

  it("ambiguous expansion retry'da aynı logical key'i, definitive sonuçtan sonra yeni key'i kullanır", async () => {
    const keys: string[] = [];
    let post = 0;
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      post += 1;
      keys.push(new Headers(init?.headers).get("Idempotency-Key") ?? "");
      if (post === 1) throw new TypeError("committed response lost");
      return jsonResponse(snapshotExpansion({
        status: "queued", scanned_count: 0, total_count: 0, eligible_count: 0,
        suppressed_count: 0, invalid_count: 0, attempt_count: 0,
      }), 202);
    });
    let sequence = 0;
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.manage"] },
      fetcher,
      newIdempotencyKey: () => `logical-expansion-key-${String(++sequence).padStart(4, "0")}`,
    });
    const firstLogicalKey = client.createIdempotencyKey();
    const input = { segment_version_id: SEGMENT_ID, expected_version: 3 };
    await expect(client.enqueueCampaignSnapshotExpansion(
      CAMPAIGN_ID, input, { idempotencyKey: firstLogicalKey },
    )).rejects.toMatchObject({ status: 0 });
    await expect(client.enqueueCampaignSnapshotExpansion(
      CAMPAIGN_ID, input, { idempotencyKey: firstLogicalKey },
    )).resolves.toMatchObject({ status: "queued" });

    const nextLogicalKey = client.createIdempotencyKey();
    expect(nextLogicalKey).not.toBe(firstLogicalKey);
    await expect(client.enqueueCampaignSnapshotExpansion(
      CAMPAIGN_ID, { ...input, expected_version: 4 }, { idempotencyKey: nextLogicalKey },
    )).resolves.toMatchObject({ status: "queued" });
    expect(keys).toEqual([firstLogicalKey, firstLogicalKey, nextLogicalKey]);
  });


  it("mutation outcome'unu body-stream/schema/identity/retryable-5xx için açıkça sınıflandırır", async () => {
    let call = 0;
    const fetcher = vi.fn<typeof fetch>(async () => {
      call += 1;
      if (call === 1) {
        return new Response(new ReadableStream<Uint8Array>({
          start(controller) { controller.error(new TypeError("response body lost")); },
        }), { status: 202, headers: { "Content-Type": "application/json" } });
      }
      if (call === 2) {
        return jsonResponse({
          ...snapshotExpansion(),
          material_hash: undefined,
        }, 202);
      }
      if (call === 3) {
        return jsonResponse(snapshotExpansion({ campaign_id: OTHER_TENANT_ID }), 202);
      }
      if (call === 4) {
        return jsonResponse({ error: { code: "retryable_500", retryable: true } }, 500);
      }
      if (call === 5) {
        return jsonResponse({ error: { code: "retryable_501", retryable: true } }, 501);
      }
      if (call === 6) {
        return jsonResponse({ error: { code: "non_retryable_500", retryable: false } }, 500);
      }
      if (call === 7) {
        return jsonResponse({ error: { code: "non_retryable_501", retryable: false } }, 501);
      }
      if (call === 8) {
        return jsonResponse({ error: { code: "temporarily_unavailable", retryable: true } }, 503);
      }
      return jsonResponse({ error: { code: "version_conflict", retryable: true } }, 409);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["campaigns.manage"] },
      fetcher,
      newIdempotencyKey: () => "campaign-outcome-idempotency-001",
    });
    const mutate = () => client.enqueueCampaignSnapshotExpansion(CAMPAIGN_ID, {
      segment_version_id: SEGMENT_ID, expected_version: 3,
    });

    await expect(mutate()).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 500, code: "retryable_500", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 501, code: "retryable_501", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 500, code: "non_retryable_500", mutationOutcome: "definitive",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 501, code: "non_retryable_501", mutationOutcome: "definitive",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 503, code: "temporarily_unavailable", mutationOutcome: "ambiguous",
    });
    await expect(mutate()).rejects.toMatchObject({
      status: 409, code: "version_conflict", mutationOutcome: "definitive",
    });
  });
  it("consent lookup'ta idempotency kullanmaz, RET'te kullanır ve tenant'ı yalnız session header'dan alır", async () => {
    const headersSeen: Headers[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const headers = new Headers(init?.headers);
      headersSeen.push(headers);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(String(init?.body)).not.toContain(OTHER_TENANT_ID);
      if (String(input).endsWith("/lookup")) return jsonResponse({
        id: VERSION_ID, brand_id: BRAND_ID, consent_type: "MESAJ", status: "ONAY",
        consent_occurred_at: "2026-08-24T20:00:00Z", observed_at: "2026-08-24T20:01:00Z",
        cache_expires_at: "2026-08-25T20:01:00Z", source: "iys", stale: false,
      });
      return jsonResponse({
        id: VERSION_ID, brand_id: BRAND_ID, status: "RET", source: "consent_api",
        occurred_at: "2026-08-24T20:00:00Z", committed_at: "2026-08-24T20:01:00Z",
        cancelled_recipient_count: 2, replayed: false,
      }, 202);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["compliance.consent.read", "compliance.consent.manage"] },
      fetcher,
      newIdempotencyKey: () => "phase4-idempotency-consent-001",
    });
    await client.lookupConsent({ brand_id: BRAND_ID, recipient: "+905551112233", tenant_id: OTHER_TENANT_ID } as never);
    await client.applyConsentRET({ brand_id: BRAND_ID, recipient: "+905551112233", status: "RET", occurred_at: "2026-08-24T20:00:00Z" });
    expect(headersSeen[0]?.has("Idempotency-Key")).toBe(false);
    expect(headersSeen[1]?.get("Idempotency-Key")).toBe("phase4-idempotency-consent-001");
  });

  it("suppression liste/create/lift uçlarını exact query, body ve güvenlik header'larına bağlar", async () => {
    const cursor = "c".repeat(65);
    const expiresAt = "2030-08-25T20:00:00Z";
    let calls = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      calls += 1;
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method === "GET") {
        expect(url.pathname).toBe("/v1/suppressions");
        expect(url.searchParams.get("limit")).toBe("25");
        expect(url.searchParams.get("cursor")).toBe(cursor);
        expect(headers.has("Idempotency-Key")).toBe(false);
        return jsonResponse({ items: [suppression()], next_cursor: "d".repeat(65) });
      }
      expect(headers.get("X-CSRF-Token")).toBe("csrf-suppression-shell-token");
      if (url.pathname === "/v1/suppressions") {
        expect(headers.get("Idempotency-Key")).toBe("s".repeat(32));
        expect(JSON.parse(String(init?.body))).toEqual({
          msisdn: "+905551112233",
          reason_code: "manual_block",
          source: "manual",
          evidence_object_id: SNAPSHOT_ID,
          expires_at: expiresAt,
        });
        return jsonResponse(suppression({ expires_at: expiresAt }), 201);
      }
      expect(url.pathname).toBe(`/v1/suppressions/${VERSION_ID}/lift`);
      expect(headers.get("Idempotency-Key")).toBe("l".repeat(32));
      expect(JSON.parse(String(init?.body))).toEqual({ reason_code: "manual_release" });
      return jsonResponse(suppression({
        status: "lifted",
        lifted_at: "2026-08-24T21:00:00Z",
        lift_reason_code: "manual_release",
      }));
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-suppression-shell-token",
        permissions: ["contacts.suppression.manage"],
      },
      fetcher,
    });

    await expect(client.listSuppressions({ limit: 25, cursor }))
      .resolves.toMatchObject({ items: [{ id: VERSION_ID }], next_cursor: "d".repeat(65) });
    await expect(client.createSuppression({
      msisdn: "+905551112233",
      reason_code: "manual_block",
      source: "manual",
      evidence_object_id: SNAPSHOT_ID,
      expires_at: expiresAt,
      tenant_id: OTHER_TENANT_ID,
    } as never, { idempotencyKey: "s".repeat(32) }))
      .resolves.toMatchObject({ id: VERSION_ID, status: "active" });
    await expect(client.liftSuppression(
      VERSION_ID,
      { reason_code: "manual_release" },
      { idempotencyKey: "l".repeat(32) },
    )).resolves.toMatchObject({ id: VERSION_ID, status: "lifted" });
    expect(calls).toBe(3);
  });

  it("suppression input, permission, PII ve response identity ihlallerini fail-closed reddeder", async () => {
    const noFetch = vi.fn<typeof fetch>();
    const authorized = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bearer", permissions: ["contacts.suppression.manage"],
      },
      fetcher: noFetch,
    });
    await expect(authorized.listSuppressions({ cursor: "x".repeat(513) }))
      .rejects.toMatchObject({ status: 400 });
    await expect(authorized.createSuppression({
      msisdn: "123456789", reason_code: "manual_block", source: "manual",
      evidence_object_id: SNAPSHOT_ID,
    })).rejects.toMatchObject({ status: 400 });
    const missingCsrf = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bff_session", permissions: ["contacts.suppression.manage"],
      },
      fetcher: noFetch,
    });
    await expect(missingCsrf.createSuppression({
      msisdn: "+905551112233", reason_code: "manual_block", source: "manual",
      evidence_object_id: SNAPSHOT_ID,
    })).rejects.toMatchObject({ status: 403 });
    expect(noFetch).not.toHaveBeenCalled();

    let responseNumber = 0;
    const leakingFetcher = vi.fn<typeof fetch>(async () => {
      responseNumber += 1;
      if (responseNumber === 1) {
        return jsonResponse({ items: [{ ...suppression(), msisdn_token: "forbidden" }] });
      }
      if (responseNumber === 2) return jsonResponse(suppression({ source: "iys" }), 201);
      return jsonResponse(suppression({
        id: OTHER_TENANT_ID,
        status: "lifted",
        lifted_at: "2026-08-24T21:00:00Z",
        lift_reason_code: "manual_release",
      }));
    });
    const strictClient = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bearer", permissions: ["contacts.suppression.manage"],
      },
      fetcher: leakingFetcher,
      newIdempotencyKey: () => "suppression-generated-key-001",
    });
    await expect(strictClient.listSuppressions()).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });
    await expect(strictClient.createSuppression({
      msisdn: "+905551112233", reason_code: "manual_block", source: "manual",
      evidence_object_id: SNAPSHOT_ID,
    })).rejects.toMatchObject({ status: 502, mutationOutcome: "ambiguous" });
    await expect(strictClient.liftSuppression(
      VERSION_ID, { reason_code: "manual_release" },
    )).rejects.toMatchObject({ status: 502, mutationOutcome: "ambiguous" });
  });

  it("suppression created/start/expiry/lift sırasını ve status alanlarını fail-closed doğrular", async () => {
    const invalidItems = [
      suppression({ created_at: "2026-08-24T20:00:01Z" }),
      suppression({ expires_at: "2026-08-24T20:00:00Z" }),
      suppression({
        status: "lifted",
        lifted_at: "2026-08-24T19:59:59Z",
        lift_reason_code: "manual_release",
      }),
      suppression({
        status: "lifted",
        lifted_at: "2026-08-24T20:00:00Z",
      }),
      suppression({
        status: "active",
        lifted_at: "2026-08-24T20:00:00Z",
        lift_reason_code: "manual_release",
      }),
      suppression({ status: "expired" }),
    ];
    let responseNumber = 0;
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bearer", permissions: ["contacts.suppression.manage"],
      },
      fetcher: vi.fn<typeof fetch>(async () => jsonResponse({
        items: [invalidItems[responseNumber++]],
      })),
    });

    for (const _item of invalidItems) {
      await expect(client.listSuppressions()).rejects.toMatchObject({
        status: 502, code: "invalid_response",
      });
    }
  });

  it("suppression GET body-stream kaybını 502, fetch transport kaybını status 0 sınıflandırır", async () => {
    const session = {
      tenantId: TENANT_ID,
      credential: "bearer" as const,
      permissions: ["contacts.suppression.manage"],
    };
    const bodyLoss = new ContractClient({
      baseUrl: "https://control.example",
      session,
      fetcher: vi.fn<typeof fetch>(async () => new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.error(new TypeError("suppression response body lost"));
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      )),
    });
    await expect(bodyLoss.listSuppressions()).rejects.toMatchObject({
      status: 502, code: "invalid_response",
    });

    const transportLoss = new ContractClient({
      baseUrl: "https://control.example",
      session,
      fetcher: vi.fn<typeof fetch>(async () => {
        throw new TypeError("suppression fetch transport lost");
      }),
    });
    await expect(transportLoss.listSuppressions()).rejects.toMatchObject({
      status: 0, code: "invalid_response",
    });
  });

  it("suppression GET/create/lift için yanlış başarılı HTTP status'larını fail-closed reddeder", async () => {
    let call = 0;
    const fetcher = vi.fn<typeof fetch>(async () => {
      call += 1;
      if (call === 1) {
        return jsonResponse({ items: [suppression()] }, 201);
      }
      if (call === 2) {
        return jsonResponse(suppression(), 200);
      }
      return jsonResponse(suppression({
        status: "lifted",
        lifted_at: "2026-08-24T21:00:00Z",
        lift_reason_code: "manual_release",
      }), 201);
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: {
        tenantId: TENANT_ID, credential: "bearer", permissions: ["contacts.suppression.manage"],
      },
      fetcher,
      newIdempotencyKey: () => "suppression-wrong-status-key",
    });

    await expect(client.listSuppressions()).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "definitive",
    });
    await expect(client.createSuppression({
      msisdn: "+905551112233",
      reason_code: "manual_block",
      source: "manual",
      evidence_object_id: SNAPSHOT_ID,
    })).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "ambiguous",
    });
    await expect(client.liftSuppression(
      VERSION_ID, { reason_code: "manual_release" },
    )).rejects.toMatchObject({
      status: 502, code: "invalid_response", mutationOutcome: "ambiguous",
    });
  });

  it("BFF mutation güvenlik bağlamı olmadan aksiyonları görünür fakat kapalı bildirir", () => {
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bff_session", permissions: ["campaigns.manage"] },
      fetcher: vi.fn<typeof fetch>(),
    });
    expect(client.hasPermission("campaigns.manage")).toBe(true);
    expect(client.canMutate("campaigns.manage")).toBe(false);
    expect(client.hasPermission("tenant_id=forged")).toBe(false);
  });

  it("Phase 5 tenant read uçlarını exact path ve 768 karakterlik opaque cursor ile çağırır", async () => {
    const cursor = "a".repeat(768);
    const paths: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input)); paths.push(`${url.pathname}${url.search}`);
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname === "/v1/wallet") return jsonResponse([{ id: VERSION_ID, currency: "TRY", funded_minor: 1000, charged_minor: 200, ledger_balance_minor: 800, held_minor: 100, available_minor: 700, version: 2, updated_at: "2026-08-24T20:00:00Z" }]);
      if (url.pathname === "/v1/ledger") return jsonResponse({ items: [{ id: VERSION_ID, wallet_id: TEMPLATE_ID, event_type: "top_up", business_reference: "top-up-1", currency: "TRY", amount_minor: 1000, reason_code: "wallet_top_up", occurred_at: "2026-08-24T20:00:00Z", postings: [{ account_type: "payment_clearing", debit_minor: 1000, credit_minor: 0, sequence: 1 }, { account_type: "prepaid_liability", debit_minor: 0, credit_minor: 1000, sequence: 2 }] }], next_cursor: cursor });
      if (url.pathname === "/v1/pricing") return jsonResponse([{ id: VERSION_ID, version: 1, name: "TRY liste", currency: "TRY", effective_from: "2026-08-24T20:00:00Z" }]);
      if (url.pathname === "/v1/tax-rules") return jsonResponse([{ id: VERSION_ID, tax_type: "VAT", version: 1, rate_basis_points: 2000, calculation_order: 1, compound_on_previous: false }]);
      return jsonResponse([{ id: VERSION_ID, version: 1, name: "1000 SMS", credit_minor: 100000, price_minor: 50000, currency: "TRY", valid_for_seconds: 2592000, approved_at: "2026-08-24T20:00:00Z" }]);
    });
    const client = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["finance.wallet.read", "finance.ledger.read", "finance.pricing.read", "finance.taxes.read"] }, fetcher });
    await client.getWallets();
    await client.listLedgerTransactions({ limit: 50, cursor, event_type: "top_up", from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" });
    await client.getCurrentPricing(); await client.getCurrentTaxRules(); await client.listApprovedPackages();
    expect(paths).toEqual([
      "/v1/wallet",
      `/v1/ledger?limit=50&cursor=${cursor}&event_type=top_up&from=2026-08-01T00%3A00%3A00Z&until=2026-08-24T00%3A00%3A00Z`,
      "/v1/pricing", "/v1/tax-rules", "/v1/packages",
    ]);
    await expect(client.listLedgerTransactions({ from: "2026-08-01T00:00:00Z" })).rejects.toMatchObject({ status: 400 });
    expect(fetcher).toHaveBeenCalledTimes(5);
  });

  it("ödeme tokenlarını yalnız allowlist body ile taşır, temizler ve sızıntılı response'u reddeder", async () => {
    const paymentToken = "opaque-payment-token-0001";
    const returnToken = "opaque-return-target-0001";
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://control.example/v1/payments");
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      expect(body).toEqual({ amount_minor: 12550, currency: "TRY", payment_method_token: paymentToken, return_target_token: returnToken, order_reference: "order-42", reason_code: "wallet_top_up" });
      expect(body).not.toHaveProperty("tenant_id");
      return jsonResponse({ payment_id: VERSION_ID, status: "unknown", reconciliation_required: true }, 202);
    });
    const client = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["finance.payments.manage"] }, fetcher, newIdempotencyKey: () => "phase5-payment-idempotency-001" });
    await expect(client.startPayment({ amount_minor: 12550, currency: "TRY", payment_method_token: paymentToken, return_target_token: returnToken, order_reference: "order-42", reason_code: "wallet_top_up", tenant_id: OTHER_TENANT_ID } as never)).resolves.toMatchObject({ reconciliation_required: true });
    await expect(client.startPayment({ amount_minor: 1, currency: "TRY", payment_method_token: "4111111111111111\n", return_target_token: returnToken, order_reference: "bad", reason_code: "wallet_top_up" })).rejects.toMatchObject({ status: 400 });
    expect(fetcher).toHaveBeenCalledTimes(1);

    const leaking = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["finance.payments.read"] }, fetcher: async () => jsonResponse({ items: [{ id: VERSION_ID, wallet_id: TEMPLATE_ID, order_reference: "order-42", amount_minor: 1, currency: "TRY", status: "succeeded", created_at: "2026-08-24T20:00:00Z", payment_method_token: paymentToken }] }) });
    await expect(leaking.listPayments()).rejects.toMatchObject({ code: "invalid_response" });
  });

  it("rapor/export ve admin dört-göz uçlarını kapalı sözleşme body'leriyle bağlar", async () => {
    const paths: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input)); paths.push(`${init?.method} ${url.pathname}${url.search}`);
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname.startsWith("/v1/reports/")) return jsonResponse({ report_code: "cost", from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z", source_of_truth: "postgresql", rows: [{ currency: "TRY", amount_minor: 12550 }] });
      if (url.pathname === "/v1/exports") {
        if (init?.method === "POST") { expect(JSON.parse(String(init.body))).toEqual({ report_code: "cost", format: "csv", filters: { from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" }, reason_code: "operator_export" }); }
        return init?.method === "POST" ? jsonResponse({ id: VERSION_ID, report_code: "cost", format: "csv", status: "pending", requested_at: "2026-08-24T20:00:00Z" }, 202) : jsonResponse({ items: [] });
      }
      if (url.pathname === "/v1/admin/pricing") return jsonResponse({ id: VERSION_ID, version: 1, name: "TRY fiyat", currency: "TRY", status: "approved", effective_from: "2026-08-25T00:00:00Z" }, 201);
      return jsonResponse({ id: VERSION_ID, cdr_import_id: TEMPLATE_ID, provider_code: "provider_a", period_start: "2026-08-01T00:00:00Z", period_end: "2026-08-24T00:00:00Z", status: "processing", currency: "TRY", started_at: "2026-08-24T20:00:00Z" }, 202);
    });
    const client = new ContractClient({ baseUrl: "https://control.example", session: { selectedTenantId: TENANT_ID, credential: "bearer", permissions: ["reports.read", "reports.export", "finance.pricing.manage", "finance.reconciliation.manage"], roles: ["platform_finance"] }, fetcher, newIdempotencyKey: () => "phase5-admin-idempotency-001" });
    await client.getFinancialReport("cost", { from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" });
    await client.listReportExports({ report_code: "cost" });
    await client.enqueueReportExport({ report_code: "cost", format: "csv", filters: { from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" }, reason_code: "operator_export" });
    await client.createApprovedPriceList({ name: "TRY fiyat", currency: "TRY", effective_from: "2026-08-25T00:00:00Z", approver_id: TEMPLATE_ID, approval_evidence_sha256: "1".repeat(64), rules: [{ operator_code: "*", message_class: "commercial", min_segments: 1, unit_minor: 12, capability_snapshot: {} }], reason_code: "approved_price_version" });
    await client.openSettlement({ source_object_id: TEMPLATE_ID, provider_code: "provider_a", period_start: "2026-08-01T00:00:00Z", period_end: "2026-08-24T00:00:00Z", currency: "TRY", source_content_sha256: "2".repeat(64), reason_code: "settlement_import" });
    expect(paths).toContain("GET /v1/reports/cost?from=2026-08-01T00%3A00%3A00Z&until=2026-08-24T00%3A00%3A00Z");
    expect(paths).toContain("POST /v1/admin/pricing"); expect(paths).toContain("POST /v1/admin/settlements");
    await expect(client.createApprovedPriceList({ name: "x", currency: "TRY", effective_from: "2026-08-25T00:00:00Z", approver_id: TEMPLATE_ID, approval_evidence_sha256: "0".repeat(64), rules: [{ operator_code: "*", message_class: "commercial", min_segments: 1, unit_minor: 1, capability_snapshot: {} }], reason_code: "approved_price_version" })).rejects.toMatchObject({ status: 400 });
    expect(fetcher).toHaveBeenCalledTimes(5);
  });

  it("rapor ve export yanıt kimliklerini filtre/path isteğine exact bağlar", async () => {
    const responses: unknown[] = [
      { report_code: "delivery", from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z", source_of_truth: "postgresql", rows: [] },
      { items: [{ id: VERSION_ID, report_code: "cost", format: "csv", status: "running", requested_at: "2026-08-24T20:00:00Z" }] },
      { id: VERSION_ID, report_code: "cost", format: "pdf", status: "pending", requested_at: "2026-08-24T20:00:00Z" },
      { id: TEMPLATE_ID, report_code: "cost", format: "csv", status: "completed", requested_at: "2026-08-24T20:00:00Z" },
    ];
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(responses.shift()));
    const client = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: ["reports.read", "reports.export"] }, fetcher, newIdempotencyKey: () => "report-export-idempotency-001" });

    await expect(client.getFinancialReport("cost", { from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" }))
      .rejects.toMatchObject({ status: 502, code: "invalid_response" });
    await expect(client.listReportExports({ report_code: "cost", status: "completed" }))
      .rejects.toMatchObject({ status: 502, code: "invalid_response" });
    await expect(client.enqueueReportExport({ report_code: "cost", format: "csv", filters: { from: "2026-08-01T00:00:00Z", until: "2026-08-24T00:00:00Z" }, reason_code: "operator_export" }))
      .rejects.toMatchObject({ status: 502, code: "invalid_response" });
    await expect(client.getReportExport(VERSION_ID))
      .rejects.toMatchObject({ status: 502, code: "invalid_response" });
    expect(fetcher).toHaveBeenCalledTimes(4);
  });

  it("müşteri ayar PATCH'lerinde yalnız bounded alanları, CSRF ve idempotency header'ını gönderir", async () => {
    const calls: { readonly path: string; readonly body: Record<string, unknown>; readonly headers: Headers }[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(init?.method).toBe("PATCH");
      calls.push({ path: url.pathname, body: JSON.parse(String(init?.body)) as Record<string, unknown>, headers: new Headers(init?.headers) });
      if (url.pathname === "/v1/otp/config") return jsonResponse({
        version: 2, code_length: 6, ttl_seconds: 300, max_attempts: 5,
        per_recipient_minute: 1, per_recipient_hour: 5, per_recipient_day: 15,
        server_classification_required: true, updated_at: "2026-08-24T20:00:00Z",
      });
      return jsonResponse({
        tenant_id: TENANT_ID, tenant_code: "acme", tenant_type: "business", legal_name: "ACME AŞ",
        trade_name: "ACME", status: "active", jurisdiction_profile: "TR", timezone: "Europe/Istanbul",
        quiet_start: "21:00", quiet_end: "09:00", default_transliteration: false,
        locale: "tr-TR", updated_at: "2026-08-24T20:00:00Z",
      });
    });
    const client = new ContractClient({
      baseUrl: "https://control.example",
      session: { tenantId: TENANT_ID, credential: "bff_session", csrfToken: "csrf-customer-settings-0001", permissions: ["otp.manage", "settings.company.manage"] },
      fetcher, newIdempotencyKey: () => "customer-idempotency-000001",
    });
    await client.updateOTPConfig({ expected_version: 1, code_length: 6, ttl_seconds: 300, max_attempts: 5, per_recipient_minute: 1, per_recipient_hour: 5, per_recipient_day: 15, server_classification_required: true });
    await client.updateCompanySettings({ expected_updated_at: "2026-08-24T19:00:00Z", timezone: "Europe/Istanbul", quiet_start: "21:00", quiet_end: "09:00", default_transliteration: false, locale: "tr-TR", legal_name: "forged" } as never);
    expect(calls.map((call) => call.path)).toEqual(["/v1/otp/config", "/v1/settings/company"]);
    for (const call of calls) {
      expect(call.headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(call.headers.get("X-CSRF-Token")).toBe("csrf-customer-settings-0001");
      expect(call.headers.get("Idempotency-Key")).toBe("customer-idempotency-000001");
      expect(call.body).not.toHaveProperty("tenant_id"); expect(call.body).not.toHaveProperty("legal_name");
      expect(call.body).not.toHaveProperty("code"); expect(call.body).not.toHaveProperty("secret");
    }
  });

  it("OTP sınıflandırma bypass'ını çağrıdan önce, inbound PII ve integration secret sızıntısını yanıtta reddeder", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: [] }, fetcher });
    await expect(client.updateOTPConfig({ expected_version: 1, code_length: 6, ttl_seconds: 300, max_attempts: 5, per_recipient_minute: 1, per_recipient_hour: 5, per_recipient_day: 15, server_classification_required: false } as never)).rejects.toMatchObject({ status: 400 });
    expect(fetcher).not.toHaveBeenCalled();

    const inboundLeak = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: [] }, fetcher: async () => jsonResponse({ items: [{ id: VERSION_ID, action: "stop", received_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:00Z", body: "STOP" }] }) });
    await expect(inboundLeak.listInbound()).rejects.toMatchObject({ code: "invalid_response" });
    const integrationLeak = new ContractClient({ baseUrl: "https://control.example", session: { tenantId: TENANT_ID, credential: "bearer", permissions: [] }, fetcher: async () => jsonResponse({ items: [{ kind: "iys", name: "IYS", status: "ready", scope: "tenant", updated_at: "2026-08-24T20:00:00Z", secret_ref: "vault://hidden" }] }) });
    await expect(integrationLeak.listIntegrationSettings()).rejects.toMatchObject({ code: "invalid_response" });
  });
});
