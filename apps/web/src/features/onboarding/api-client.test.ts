import { describe, expect, it, vi } from "vitest";

import {
  Phase2ApiClient,
  Phase2ApiError,
  type TenantSession,
} from "./api-client";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const OTHER_TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const RESOURCE_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";

const bearerSession: TenantSession = {
  tenantId: TENANT_ID,
  credential: "bearer",
  permissions: ["onboarding.manage", "contacts.read"],
};

function jsonResponse(body: unknown, status = 200, headers?: HeadersInit): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

describe("Phase2ApiClient security boundary", () => {
  it("uses only the authorized session tenant and fixed fetch controls", async () => {
    let capturedURL = "";
    let capturedInit: RequestInit | undefined;
    const fetcher: typeof fetch = async (input, init) => {
      capturedURL = String(input);
      capturedInit = init;
      return jsonResponse({ items: [] });
    };
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example/base",
      session: bearerSession,
      fetcher,
    });

    await client.listContacts();

    expect(capturedURL).toBe("https://control.internal.example/v1/contacts");
    const headers = new Headers(capturedInit?.headers);
    expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    expect(headers.has("Authorization")).toBe(false);
    expect(headers.has("apikey")).toBe(false);
    expect(capturedInit).toMatchObject({
      cache: "no-store",
      credentials: "include",
      redirect: "error",
    });
  });

  it("drops extra tenant fields and adds a stable idempotency header", async () => {
    let capturedInit: RequestInit | undefined;
    const fetcher: typeof fetch = async (_input, init) => {
      capturedInit = init;
      return jsonResponse({
        id: RESOURCE_ID,
        source: "portal",
        requested_services: ["sms"],
        risk_score: 0,
        status: "draft",
        created_at: "2026-08-24T00:00:00Z",
        updated_at: "2026-08-24T00:00:00Z",
      }, 201);
    };
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
      newIdempotencyKey: () => "idem-phase2-00000001",
    });
    const poisoned = {
      company_identifier: "1234567890",
      requested_services: ["sms"] as const,
      tenant_id: OTHER_TENANT_ID,
      actor_id: OTHER_TENANT_ID,
      risk_score: 100,
    };

    await client.createApplication(poisoned);

    const headers = new Headers(capturedInit?.headers);
    expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    expect(headers.get("Idempotency-Key")).toBe("idem-phase2-00000001");
    expect(JSON.parse(String(capturedInit?.body))).toEqual({
      company_identifier: "1234567890",
      requested_services: ["sms"],
    });
  });

  it("fails BFF mutations and JSON previews closed without CSRF context", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        permissions: ["onboarding.manage", "contacts.import"],
      },
      fetcher,
    });

    await expect(client.createApplication({
      company_identifier: "1234567890",
      requested_services: ["sms"],
    })).rejects.toMatchObject({ code: "csrf_context_missing", status: 403 });
    await expect(client.previewImport(
      RESOURCE_ID,
      {
        format: "csv",
        mapping: { msisdn: 0, first_name: -1, last_name: -1, custom: {} },
        duplicate_policy: "skip",
        has_header: true,
      },
    )).rejects.toMatchObject({ code: "csrf_context_missing", status: 403 });
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("rejects path and source-object injection before network access", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
    });

    expect(() => client.submitApplication("../../other-tenant")).toThrow(
      "Invalid resource identifier.",
    );
    await expect(client.previewImport(
      "../../other-tenant",
      {
        format: "csv",
        mapping: { msisdn: 0, first_name: -1, last_name: -1, custom: {} },
        duplicate_policy: "skip",
        has_header: false,
      },
    )).rejects.toThrow("Invalid resource identifier.");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("sends preview and run as exact JSON contracts without file bytes or caller locations", async () => {
    const calls: Array<{ readonly url: string; readonly init?: RequestInit }> = [];
    const fetcher: typeof fetch = async (input, init) => {
      const url = String(input);
      calls.push({ url, ...(init === undefined ? {} : { init }) });
      if (url.endsWith("/preview")) {
        return jsonResponse({ rows: [] });
      }
      return jsonResponse({
        total_rows: 1,
        accepted_rows: 1,
        rejected_rows: 0,
        duplicate_rows: 0,
      });
    };
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
      newIdempotencyKey: () => "import-run-idempotency-0001",
    });
    const metadata = {
      format: "csv" as const,
      mapping: { msisdn: 0, first_name: -1, last_name: -1, custom: {} },
      duplicate_policy: "skip" as const,
      has_header: true,
      source_url: "https://attacker.invalid/contacts.csv",
      file: "raw-file-bytes",
    };

    await client.previewImport(RESOURCE_ID, metadata);
    await client.runImport(RESOURCE_ID, metadata);

    const exactMetadata = {
      format: "csv",
      mapping: { msisdn: 0, first_name: -1, last_name: -1, custom: {} },
      duplicate_policy: "skip",
      has_header: true,
    };
    expect(calls.map((call) => call.url)).toEqual([
      "https://control.internal.example/v1/contact-imports/preview",
      `https://control.internal.example/v1/contact-imports/${RESOURCE_ID}/run`,
    ]);
    expect(JSON.parse(String(calls[0]?.init?.body))).toEqual({
      source_object_id: RESOURCE_ID,
      ...exactMetadata,
    });
    expect(JSON.parse(String(calls[1]?.init?.body))).toEqual(exactMetadata);
    expect(typeof calls[0]?.init?.body).toBe("string");
    expect(typeof calls[1]?.init?.body).toBe("string");

    const previewHeaders = new Headers(calls[0]?.init?.headers);
    const runHeaders = new Headers(calls[1]?.init?.headers);
    expect(previewHeaders.get("Content-Type")).toBe("application/json");
    expect(previewHeaders.has("Idempotency-Key")).toBe(false);
    expect(runHeaders.get("Content-Type")).toBe("application/json");
    expect(runHeaders.get("Idempotency-Key")).toBe("import-run-idempotency-0001");
  });

  it("does not expose an upstream plaintext error message", async () => {
    const fetcher: typeof fetch = async () => jsonResponse({
      error: {
        code: "invalid_request",
        message: "sensitive upstream detail: 905551112233",
        request_id: RESOURCE_ID,
        retryable: false,
      },
    }, 400);
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
    });

    const rejection = client.listContacts();
    await expect(rejection).rejects.toBeInstanceOf(Phase2ApiError);
    await expect(rejection).rejects.toMatchObject({
      code: "invalid_request",
      message: "API request could not be completed.",
      requestId: RESOURCE_ID,
    });
  });

  it("rejects oversized declared JSON responses before reading the body", async () => {
    const fetcher: typeof fetch = async () => jsonResponse(
      { items: [] },
      200,
      { "Content-Length": String(1024 * 1024 + 1) },
    );
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
    });

    await expect(client.listContacts()).rejects.toMatchObject({
      code: "invalid_response",
      status: 200,
    });
  });
});
describe("Phase2ApiClient contact-list membership contract", () => {
  const LIST_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd0";
  const CONTACT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
  const IDEMPOTENCY_KEY = "membership-command-0001";

  it("uses the externally supplied key and accepts only exact empty 204 for add/remove", async () => {
    const calls: Array<{ readonly url: string; readonly init?: RequestInit }> = [];
    const fetcher: typeof fetch = async (input, init) => {
      calls.push({ url: String(input), ...(init === undefined ? {} : { init }) });
      return new Response(null, { status: 204 });
    };
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-membership-token",
        permissions: ["contacts.read", "contacts.manage"],
      },
      fetcher,
    });

    await client.addContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY);
    await client.removeContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY);

    expect(calls.map((call) => call.url)).toEqual([
      `https://control.internal.example/v1/contact-lists/${LIST_ID}/members/${CONTACT_ID}`,
      `https://control.internal.example/v1/contact-lists/${LIST_ID}/members/${CONTACT_ID}`,
    ]);
    expect(calls[0]?.init).toMatchObject({
      method: "POST",
      body: "{}",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
    });
    expect(calls[1]?.init).toMatchObject({
      method: "DELETE",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
    });
    expect(calls[1]?.init?.body).toBeUndefined();
    for (const call of calls) {
      const headers = new Headers(call.init?.headers);
      expect(headers.get("Idempotency-Key")).toBe(IDEMPOTENCY_KEY);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(headers.get("X-CSRF-Token")).toBe("csrf-membership-token");
    }
    expect(new Headers(calls[0]?.init?.headers).get("Content-Type")).toBe("application/json");
    expect(new Headers(calls[1]?.init?.headers).has("Content-Type")).toBe(false);
  });

  it("rejects wrong successful statuses and non-empty declared 204 responses", async () => {
    const wrongStatus = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => jsonResponse({}, 200),
    });
    await expect(
      wrongStatus.addContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({ code: "invalid_response", status: 200 });

    const nonEmptyDeclared = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => new Response(null, {
        status: 204,
        headers: { "Content-Length": "1" },
      }),
    });
    await expect(
      nonEmptyDeclared.removeContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({ code: "invalid_response", status: 204 });
  });

  it("preserves canonical errors and validates ids/keys before network access", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      error: {
        code: "membership_conflict",
        message: "sensitive upstream detail",
        request_id: RESOURCE_ID,
        retryable: false,
      },
    }, 409));
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
      newIdempotencyKey: () => IDEMPOTENCY_KEY,
    });

    await expect(
      client.addContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({
      code: "membership_conflict",
      message: "API request could not be completed.",
      status: 409,
    });
    expect(client.createIdempotencyKey()).toBe(IDEMPOTENCY_KEY);
    expect(() =>
      client.addContactListMember("../../other-tenant", CONTACT_ID, IDEMPOTENCY_KEY)
    ).toThrow("Invalid resource identifier.");
    await expect(
      client.removeContactListMember(LIST_ID, CONTACT_ID, "short"),
    ).rejects.toThrow("Invalid idempotency key.");
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("fails membership mutations closed when a BFF session lacks CSRF", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        permissions: ["contacts.read", "contacts.manage"],
      },
      fetcher,
    });

    await expect(
      client.addContactListMember(LIST_ID, CONTACT_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({ code: "csrf_context_missing", status: 403 });
    expect(fetcher).not.toHaveBeenCalled();
  });
});

describe("Phase2ApiClient contact custom-field create contract", () => {
  const IDEMPOTENCY_KEY = "custom-field-command-0001";
  const input = {
    field_key: "customer_tier",
    display_name: "Customer tier",
    data_type: "enum" as const,
    validation_rules: { allowed: ["standard", "priority"] },
  };
  const projection = {
    id: "018f4c2a-1b2c-7d8e-9f01-23456789abd4",
    ...input,
    status: "active",
    created_at: "2026-08-24T00:00:00Z",
    updated_at: "2026-08-24T00:00:01Z",
  };

  it("sends only the exact body with the caller-owned key and accepts exact 201 JSON", async () => {
    let capturedURL = "";
    let capturedInit: RequestInit | undefined;
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example/base",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-custom-field-token",
        permissions: ["contacts.read", "contacts.manage"],
      },
      fetcher: async (request, init) => {
        capturedURL = String(request);
        capturedInit = init;
        return jsonResponse(projection, 201, {
          "Content-Type": "application/json; charset=utf-8",
        });
      },
    });
    const poisoned = {
      ...input,
      display_name: "  Customer tier  ",
      tenant_id: OTHER_TENANT_ID,
      actor_id: RESOURCE_ID,
      status: "active",
    };

    await expect(
      client.createContactCustomField(poisoned, IDEMPOTENCY_KEY),
    ).resolves.toEqual(projection);

    expect(capturedURL).toBe(
      "https://control.internal.example/v1/contact-custom-fields",
    );
    expect(capturedInit).toMatchObject({
      method: "POST",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
    });
    expect(JSON.parse(String(capturedInit?.body))).toEqual(input);
    const headers = new Headers(capturedInit?.headers);
    expect(headers.get("Accept")).toBe("application/json");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("Idempotency-Key")).toBe(IDEMPOTENCY_KEY);
    expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-custom-field-token");
  });

  it("rejects invalid keys, names, types, and bounded plain-object rules before network", () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
    });
    const tooManyRules = Object.fromEntries(
      Array.from({ length: 65 }, (_, index) => [`rule_${index}`, true]),
    );
    const invalidInputs = [
      { ...input, field_key: "A" },
      { ...input, display_name: "   " },
      { ...input, display_name: "x".repeat(201) },
      { ...input, data_type: "json" },
      { ...input, validation_rules: [] },
      { ...input, validation_rules: tooManyRules },
      { ...input, validation_rules: { payload: "ü".repeat(16 * 1024) } },
      { ...input, validation_rules: { invalid: Number.NaN } },
    ];

    for (const invalid of invalidInputs) {
      let failure: unknown;
      try {
        client.createContactCustomField(invalid as typeof input, IDEMPOTENCY_KEY);
      } catch (error: unknown) {
        failure = error;
      }
      expect(failure).toMatchObject({ code: "invalid_request", status: 400 });
    }
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("rejects wrong success status, content, identity, timestamps, bounds, and extra fields", async () => {
    const cases: Array<{ readonly response: Response; readonly status: number }> = [
      { response: jsonResponse(projection, 200), status: 200 },
      {
        response: new Response(JSON.stringify(projection), {
          status: 201,
          headers: { "Content-Type": "text/plain" },
        }),
        status: 201,
      },
      { response: jsonResponse({ ...projection, id: "not-a-uuid" }, 201), status: 201 },
      { response: jsonResponse({ ...projection, field_key: "other_key" }, 201), status: 201 },
      {
        response: jsonResponse({ ...projection, validation_rules: { allowed: ["other"] } }, 201),
        status: 201,
      },
      { response: jsonResponse({ ...projection, created_at: "not-a-date" }, 201), status: 201 },
      { response: jsonResponse({ ...projection, created_at: "2026-02-30T00:00:00Z" }, 201), status: 201 },
      { response: jsonResponse({ ...projection, status: "retired" }, 201), status: 201 },
      {
        response: jsonResponse({ ...projection, tenant_id: TENANT_ID, actor_id: RESOURCE_ID }, 201),
        status: 201,
      },
    ];

    for (const testCase of cases) {
      const client = new Phase2ApiClient({
        baseUrl: "https://control.internal.example",
        session: bearerSession,
        fetcher: async () => testCase.response,
      });
      await expect(client.createContactCustomField(input, IDEMPOTENCY_KEY))
        .rejects.toMatchObject({ code: "invalid_response", status: testCase.status });
    }
  });

  it("keeps canonical HTTP errors and fails invalid mutation context before network", async () => {
    const errorResponse = (status: number, code: string, retryable: boolean) =>
      jsonResponse({
        error: {
          code,
          message: "sensitive upstream custom-field detail",
          request_id: RESOURCE_ID,
          retryable,
        },
      }, status);
    const conflict = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => errorResponse(409, "custom_field_conflict", false),
    });
    await expect(conflict.createContactCustomField(input, IDEMPOTENCY_KEY))
      .rejects.toMatchObject({
        code: "custom_field_conflict",
        message: "API request could not be completed.",
        requestId: RESOURCE_ID,
        status: 409,
      });
    const unavailable = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => errorResponse(503, "service_unavailable", true),
    });
    await expect(unavailable.createContactCustomField(input, IDEMPOTENCY_KEY))
      .rejects.toMatchObject({ code: "service_unavailable", retryable: true, status: 503 });

    const fetcher = vi.fn<typeof fetch>();
    const missingCSRF = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        permissions: ["contacts.manage"],
      },
      fetcher,
    });
    await expect(missingCSRF.createContactCustomField(input, IDEMPOTENCY_KEY))
      .rejects.toMatchObject({ code: "csrf_context_missing", status: 403 });
    await expect(conflict.createContactCustomField(input, "short"))
      .rejects.toThrow("Invalid idempotency key.");
    expect(fetcher).not.toHaveBeenCalled();
  });
});

describe("Phase2ApiClient contact-tag relation contract", () => {
  const CONTACT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
  const TAG_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd2";
  const IDEMPOTENCY_KEY = "contact-tag-command-0001";

  it("uses the externally supplied key and accepts only exact empty 204", async () => {
    let capturedURL = "";
    let capturedInit: RequestInit | undefined;
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-contact-tag-token",
        permissions: ["contacts.read", "contacts.manage"],
      },
      fetcher: async (input, init) => {
        capturedURL = String(input);
        capturedInit = init;
        return new Response(null, { status: 204 });
      },
    });

    await client.addContactTag(CONTACT_ID, TAG_ID, IDEMPOTENCY_KEY);

    expect(capturedURL).toBe(
      `https://control.internal.example/v1/contacts/${CONTACT_ID}/tags/${TAG_ID}`,
    );
    expect(capturedInit).toMatchObject({
      method: "POST",
      body: "{}",
      credentials: "include",
      cache: "no-store",
      redirect: "error",
    });
    const headers = new Headers(capturedInit?.headers);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("Idempotency-Key")).toBe(IDEMPOTENCY_KEY);
    expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-contact-tag-token");
  });

  it("rejects every non-exact success shape and keeps 409 canonical", async () => {
    const wrongStatus = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => jsonResponse({}, 200),
    });
    await expect(
      wrongStatus.addContactTag(CONTACT_ID, TAG_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({ code: "invalid_response", status: 200 });

    const nonEmptyDeclared = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => new Response(null, {
        status: 204,
        headers: { "Content-Length": "1" },
      }),
    });
    await expect(
      nonEmptyDeclared.addContactTag(CONTACT_ID, TAG_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({ code: "invalid_response", status: 204 });

    const conflict = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher: async () => jsonResponse({
        error: {
          code: "contact_tag_conflict",
          message: "sensitive upstream relation detail",
          request_id: RESOURCE_ID,
          retryable: false,
        },
      }, 409),
    });
    await expect(
      conflict.addContactTag(CONTACT_ID, TAG_ID, IDEMPOTENCY_KEY),
    ).rejects.toMatchObject({
      code: "contact_tag_conflict",
      message: "API request could not be completed.",
      requestId: RESOURCE_ID,
      status: 409,
    });
  });

  it("validates both ids and the caller-owned key before network access", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const client = new Phase2ApiClient({
      baseUrl: "https://control.internal.example",
      session: bearerSession,
      fetcher,
    });

    expect(() => client.addContactTag("../../other-tenant", TAG_ID, IDEMPOTENCY_KEY))
      .toThrow("Invalid resource identifier.");
    expect(() => client.addContactTag(CONTACT_ID, "not-a-tag", IDEMPOTENCY_KEY))
      .toThrow("Invalid resource identifier.");
    await expect(client.addContactTag(CONTACT_ID, TAG_ID, "short"))
      .rejects.toThrow("Invalid idempotency key.");
    expect(fetcher).not.toHaveBeenCalled();
  });
});
