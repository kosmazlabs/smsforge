import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";
import { ContractClient } from "./contract-client";
import { CustomerWorkspace } from "./CustomerWorkspaces";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const ITEM_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};
const companySettings = {
  tenant_id: TENANT_ID,
  tenant_code: "ACME",
  tenant_type: "enterprise",
  legal_name: "Acme İletişim A.Ş.",
  trade_name: "Acme",
  status: "active",
  jurisdiction_profile: "TR",
  timezone: "Europe/Istanbul",
  quiet_start: "22:00",
  quiet_end: "09:00",
  default_transliteration: false,
  locale: "tr-TR" as const,
  updated_at: "2026-08-24T20:00:00Z",
};
const CURSOR_A = "v1." + "a".repeat(32) + "_segment-" + "b".repeat(32);
const CURSOR_B = "v1." + "c".repeat(32) + "_segment-" + "d".repeat(32);

function auditItem(eventType = "message.accepted") {
  return {
    id: ITEM_ID,
    evidence_id: TENANT_ID,
    sequence: 1,
    event_type: eventType,
    aggregate_type: "message",
    aggregate_id: TENANT_ID,
    event_occurred_at: "2026-08-24T20:00:00Z",
    generated_at: "2026-08-24T20:00:01Z",
    payload_sha256: "a".repeat(64),
    previous_sha256: null,
    chain_sha256: "b".repeat(64),
    retention_until: "2027-08-24T20:00:00Z",
    legal_hold: false,
  };
}

function esignItem(purpose = "company.settings.update") {
  return {
    id: ITEM_ID,
    method: "qualified_e_signature",
    purpose,
    status: "verified",
    verified_at: "2026-08-24T20:00:00Z",
    expires_at: "2026-08-24T21:00:00Z",
    revoked_at: null,
  };
}

function teamItem(roleName = "Firma yöneticisi") {
  return {
    id: ITEM_ID,
    member_subject_id: TENANT_ID,
    role_code: "owner",
    role_name: roleName,
    status: "active",
    valid_from: "2026-08-24T20:00:00Z",
    valid_until: null,
    created_at: "2026-08-24T20:00:00Z",
    updated_at: "2026-08-24T20:00:00Z",
  };
}

function inboundItem(action = "suppression_applied") {
  return {
    id: ITEM_ID,
    provider_id: "provider-a",
    short_code: "4609",
    action,
    received_at: "2026-08-24T20:00:00Z",
    created_at: "2026-08-24T20:00:01Z",
  };
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function renderCustomer(path: string, permissions: readonly string[], roles: readonly ("owner" | "developer" | "reporter")[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter({
    authorizedTenantSession: { tenantId: TENANT_ID, credential: "bearer", permissions, roles },
    tenantFetcher: fetcher,
  });
  render(<RuntimeConfigProvider value={runtimeConfig}><RouterProvider router={router} /></RuntimeConfigProvider>);
  return router;
}

afterEach(() => { vi.restoreAllMocks(); window.history.replaceState({}, "", "/"); });

describe("Müşteri çalışma alanları", () => {
  it("OTP DB store adapter'ı yokken başarı taklidi yerine açık fail-closed durumunu gösterir", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      error: { code: "service_unavailable", message: "unavailable", request_id: ITEM_ID, retryable: true, details: {} },
    }, 503));
    const router = renderCustomer("/otp", ["otp.read"], ["developer"], fetcher);
    expect(await screen.findByRole("heading", { name: "OTP security status" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("fail-closed");
    expect(screen.getByText(/Local environments never simulate sending codes without this DB store/)).toBeInTheDocument();
    expect(screen.queryByText(/sample|demo/i)).not.toBeInTheDocument();
    router.dispose();
  });

  it("inbound ekranında yalnız PII-siz action projeksiyonunu gösterir", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(new URL(String(input)).pathname).toBe("/v1/inbound");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      return jsonResponse({ items: [{
        id: ITEM_ID, provider_id: "provider-a", short_code: "4609", action: "suppression_applied",
        received_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:01Z",
      }] });
    });
    const router = renderCustomer("/inbound", ["messages.inbound.read"], ["reporter"], fetcher);
    expect(await screen.findByText("suppression_applied")).toBeInTheDocument();
    expect(screen.getByText(/excludes message bodies and sender numbers/i)).toBeInTheDocument();
    expect(document.body.textContent).not.toContain("+905551112233");
    router.dispose();
  });

  it("security ekranını server'ın immutable AAL2/CSRF/e-imza/OTP sonucundan üretir", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      mfa: { required: true, provider: "supabase_totp", required_assurance_level: "aal2" },
      bff_session: { ttl_seconds: 28800, cookie_http_only: true, cookie_secure: true, cookie_same_site: "strict" },
      csrf: { exact_origin_required: true, double_submit_token_required: true },
      esign: { maximum_session_ttl_seconds: 28800, fake_adapter_allowed_in_production: false },
      otp: { plaintext_storage_allowed: false, server_classification_required: true },
    }));
    const router = renderCustomer("/settings/security", ["settings.security.read"], ["owner"], fetcher);
    expect(await screen.findByRole("heading", { name: "Server-enforced security controls" })).toBeInTheDocument();
    expect(screen.getByText("supabase_totp / aal2")).toBeInTheDocument();
    expect(screen.getByText("Exact origin + double submit")).toBeInTheDocument();
    expect(screen.getByText("Forbidden")).toBeInTheDocument();
    router.dispose();
  });

  it("firma varsayılanlarını etiketli formdan gerçek PATCH ile kaydeder ve sunucu sonucunu duyurur", async () => {
    const user = userEvent.setup();
    const updated = {
      ...companySettings,
      timezone: "Europe/Berlin",
      locale: "en-US" as const,
      updated_at: "2026-08-24T20:01:00Z",
    };
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(new URL(String(input)).pathname).toBe("/v1/settings/company");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method !== "PATCH") return jsonResponse(companySettings);

      expect(new Headers(init.headers).get("Idempotency-Key")).toMatch(/^[0-9a-f-]{36}$/i);
      expect(JSON.parse(String(init.body))).toEqual({
        expected_updated_at: companySettings.updated_at,
        timezone: "Europe/Berlin",
        quiet_start: companySettings.quiet_start,
        quiet_end: companySettings.quiet_end,
        default_transliteration: companySettings.default_transliteration,
        locale: "en-US",
      });
      expect(String(init.body)).not.toContain("legal_name");
      return jsonResponse(updated);
    });
    const router = renderCustomer(
      "/settings/company",
      ["settings.company.read", "settings.company.manage"],
      ["owner"],
      fetcher,
    );

    const form = await screen.findByRole("form", { name: "Messaging defaults" });
    expect(form).toHaveAccessibleDescription(/fresh step-up verification for settings\.company\.update/i);
    const timezone = screen.getByLabelText("Timezone");
    const save = screen.getByRole("button", { name: "Save safe fields" });
    expect(save).toBeDisabled();
    expect(screen.getByLabelText("Quiet hours start")).toHaveValue("22:00");
    expect(screen.getByLabelText("Quiet hours end")).toHaveValue("09:00");
    expect(screen.getByLabelText("Language", { selector: "select" })).toHaveValue("tr-TR");
    expect(screen.getByLabelText("Default transliteration")).not.toBeChecked();

    await user.clear(timezone);
    await user.type(timezone, "Europe/Berlin");
    await user.selectOptions(screen.getByLabelText("Language", { selector: "select" }), "en-US");
    expect(save).toBeEnabled();
    await user.click(save);

    expect(await screen.findByRole("status", { name: "" })).toHaveTextContent("Settings saved by the server.");
    expect(timezone).toHaveValue("Europe/Berlin");
    expect(save).toBeDisabled();
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("aynı render turundaki iki senkron submit için yalnız bir PATCH başlatır", async () => {
    let resolvePatch!: (response: Response) => void;
    const deferredPatch = new Promise<Response>((resolve) => { resolvePatch = resolve; });
    const updated = {
      ...companySettings,
      locale: "en-US" as const,
      updated_at: "2026-08-24T20:01:00Z",
    };
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      if (init?.method === "PATCH") return await deferredPatch;
      return jsonResponse(companySettings);
    });
    const router = renderCustomer(
      "/settings/company",
      ["settings.company.read", "settings.company.manage"],
      ["owner"],
      fetcher,
    );

    const form = await screen.findByRole("form", { name: "Messaging defaults" });
    fireEvent.change(screen.getByLabelText("Language", { selector: "select" }), { target: { value: "en-US" } });
    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });

    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(fetcher.mock.calls.filter(([, init]) => init?.method === "PATCH")).toHaveLength(1);
    await act(async () => {
      resolvePatch(jsonResponse(updated));
      await deferredPatch;
    });
    expect(await screen.findByText("Settings saved by the server.")).toBeInTheDocument();
    router.dispose();
  });

  it("manage izni olmayan oturumda ayarları salt okunur gösterir ve PATCH yüzeyi üretmez", async () => {
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      expect(init?.method).not.toBe("PATCH");
      return jsonResponse(companySettings);
    });
    const router = renderCustomer("/settings/company", ["settings.company.read"], ["owner"], fetcher);

    expect(await screen.findByText("Read-only: missing settings.company.manage permission.")).toHaveAttribute("role", "status");
    expect(screen.getByText("Europe/Istanbul")).toBeInTheDocument();
    expect(screen.queryByRole("form", { name: "Messaging defaults" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save safe fields" })).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("sunucunun step-up reddini güvenli hata koduyla fail-closed gösterir", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      if (init?.method !== "PATCH") return jsonResponse(companySettings);
      return jsonResponse({
        error: { code: "step_up_required", message: "hidden", request_id: ITEM_ID, retryable: false, details: {} },
      }, 403);
    });
    const router = renderCustomer(
      "/settings/company",
      ["settings.company.read", "settings.company.manage"],
      ["owner"],
      fetcher,
    );

    await screen.findByRole("form", { name: "Messaging defaults" });
    await user.selectOptions(screen.getByLabelText("Language", { selector: "select" }), "en-US");
    await user.click(screen.getByRole("button", { name: "Save safe fields" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("Error code: step_up_required");
    expect(screen.queryByText("hidden")).not.toBeInTheDocument();
    expect(screen.queryByText("Settings saved by the server.")).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("eşzamanlı güncellemede başarı taklidi yapmaz ve authoritative değeri yeniden yükler", async () => {
    const user = userEvent.setup();
    let getCalls = 0;
    const authoritative = {
      ...companySettings,
      timezone: "Europe/London",
      updated_at: "2026-08-24T20:02:00Z",
    };
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      if (init?.method === "PATCH") {
        return jsonResponse({
          error: { code: "concurrent_update", message: "hidden", request_id: ITEM_ID, retryable: false, details: {} },
        }, 409);
      }
      getCalls += 1;
      return jsonResponse(getCalls === 1 ? companySettings : authoritative);
    });
    const router = renderCustomer(
      "/settings/company",
      ["settings.company.read", "settings.company.manage"],
      ["owner"],
      fetcher,
    );

    await screen.findByRole("form", { name: "Messaging defaults" });
    await user.selectOptions(screen.getByLabelText("Language", { selector: "select" }), "en-US");
    await user.click(screen.getByRole("button", { name: "Save safe fields" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("concurrent_update");
    await user.click(screen.getByRole("button", { name: "Reload server values" }));

    expect(await screen.findByLabelText("Timezone")).toHaveValue("Europe/London");
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
    expect(getCalls).toBe(2);
    expect(fetcher).toHaveBeenCalledTimes(3);
    router.dispose();
  });
  it.each([
    {
      name: "gelen mesaj",
      path: "/inbound",
      permission: "messages.inbound.read",
      endpoint: "/v1/inbound",
      limit: 50,
      navigationName: "Inbound message pages",
      item: inboundItem,
      firstMarker: "first.inbound",
      lastMarker: "last.inbound",
    },
    {
      name: "denetim delili",
      path: "/audit/evidence",
      permission: "audit.evidence.read",
      endpoint: "/v1/audit/evidence",
      limit: 50,
      navigationName: "Audit evidence pages",
      item: auditItem,
      firstMarker: "first.audit.event",
      lastMarker: "last.audit.event",
    },
    {
      name: "e-imza oturumu",
      path: "/auth/esign",
      permission: "auth.esign.read",
      endpoint: "/v1/sessions/esign",
      limit: 50,
      navigationName: "E-sign session pages",
      item: esignItem,
      firstMarker: "first.esign.purpose",
      lastMarker: "last.esign.purpose",
    },
    {
      name: "ekip üyesi",
      path: "/settings/team",
      permission: "settings.team.read",
      endpoint: "/v1/settings/team",
      limit: 100,
      navigationName: "Team member pages",
      item: teamItem,
      firstMarker: "İlk rol",
      lastMarker: "Son rol",
    },
  ])("$name sayfalarında opaque cursor'ı exact kodlar; boş ara sayfadan ileri ve geri gider", async (testCase) => {
    const user = userEvent.setup();
    const calls: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const requestUrl = String(input);
      calls.push(requestUrl);
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      const cursor = new URL(requestUrl).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [testCase.item(testCase.firstMarker)], next_cursor: CURSOR_A });
      if (cursor === CURSOR_A) return jsonResponse({ items: [], next_cursor: CURSOR_B });
      if (cursor === CURSOR_B) return jsonResponse({ items: [testCase.item(testCase.lastMarker)] });
      throw new Error("unexpected cursor");
    });
    const router = renderCustomer(testCase.path, [testCase.permission], ["owner"], fetcher);

    expect(await screen.findByText(testCase.firstMarker)).toBeInTheDocument();
    const navigation = screen.getByRole("navigation", { name: testCase.navigationName });
    const controls = within(navigation);
    expect(controls.getByText("Page 1")).toHaveAttribute("aria-current", "page");
    expect(controls.getByRole("button", { name: "Previous" })).toBeDisabled();
    expect(controls.getByRole("button", { name: "Next" })).toBeEnabled();

    await user.click(controls.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("No records found for this company.")).toBeInTheDocument();
    expect(controls.getByText("Page 2")).toHaveAttribute("aria-current", "page");
    expect(controls.getByRole("button", { name: "Next" })).toBeEnabled();

    await user.click(controls.getByRole("button", { name: "Next" }));
    expect(await screen.findByText(testCase.lastMarker)).toBeInTheDocument();
    expect(controls.getByText("Page 3")).toHaveAttribute("aria-current", "page");

    await user.click(controls.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("No records found for this company.")).toBeInTheDocument();
    expect(controls.getByText("Page 2")).toBeInTheDocument();

    await user.click(controls.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText(testCase.firstMarker)).toBeInTheDocument();
    expect(controls.getByText("Page 1")).toBeInTheDocument();

    const base = runtimeConfig.apiBaseUrl + testCase.endpoint + "?limit=" + testCase.limit;
    expect(calls).toEqual([
      base,
      base + "&cursor=" + CURSOR_A,
      base + "&cursor=" + CURSOR_B,
      base + "&cursor=" + CURSOR_A,
      base,
    ]);
    router.dispose();
  });

  it("klavye navigasyonunda loading kilidini ve AbortSignal yaşam döngüsünü uygular", async () => {
    const user = userEvent.setup();
    let resolveSecond!: (response: Response) => void;
    const secondPage = new Promise<Response>((resolve) => { resolveSecond = resolve; });
    let secondSignal: AbortSignal | null | undefined;
    let callCount = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      callCount += 1;
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === CURSOR_A) {
        secondSignal = init?.signal;
        return await secondPage;
      }
      return jsonResponse({ items: [esignItem("keyboard.first")], next_cursor: CURSOR_A });
    });
    const router = renderCustomer("/auth/esign", ["auth.esign.read"], ["owner"], fetcher);

    expect(await screen.findByText("keyboard.first")).toBeInTheDocument();
    const section = screen.getByRole("heading", { name: "E-sign step-up sessions" }).closest("section");
    const navigation = screen.getByRole("navigation", { name: "E-sign session pages" });
    const controls = within(navigation);
    const next = controls.getByRole("button", { name: "Next" });
    next.focus();
    await user.keyboard("{Enter}");

    expect(next).toBeDisabled();
    expect(controls.getByRole("button", { name: "Previous" })).toBeDisabled();
    expect(section).toHaveAttribute("aria-busy", "true");
    fireEvent.click(next);
    expect(callCount).toBe(2);

    await act(async () => {
      resolveSecond(jsonResponse({ items: [esignItem("keyboard.second")] }));
      await secondPage;
    });
    expect(await screen.findByText("keyboard.second")).toBeInTheDocument();
    expect(section).toHaveAttribute("aria-busy", "false");
    expect(controls.getByText("Page 2")).toHaveAttribute("aria-current", "page");

    const previous = controls.getByRole("button", { name: "Previous" });
    previous.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("keyboard.first")).toBeInTheDocument();
    expect(secondSignal?.aborted).toBe(true);
    expect(callCount).toBe(3);
    router.dispose();
  });

  it("self-reference next_cursor yanıtını fail-closed reddeder", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const cursor = new URL(String(input)).searchParams.get("cursor");
      return cursor === null
        ? jsonResponse({ items: [auditItem("self.first")], next_cursor: CURSOR_A })
        : jsonResponse({ items: [auditItem("self.invalid")], next_cursor: CURSOR_A });
    });
    const router = renderCustomer("/audit/evidence", ["audit.evidence.read"], ["owner"], fetcher);

    expect(await screen.findByText("self.first")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_cursor_chain");
    expect(screen.queryByText("self.invalid")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry this page" })).toBeEnabled();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    expect(document.body.textContent).not.toContain(CURSOR_A);
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("aktif geçmişe dönen cursor cycle yanıtını fail-closed reddeder", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [auditItem("cycle.first")], next_cursor: CURSOR_A });
      if (cursor === CURSOR_A) return jsonResponse({ items: [auditItem("cycle.second")], next_cursor: CURSOR_B });
      return jsonResponse({ items: [auditItem("cycle.invalid")], next_cursor: CURSOR_A });
    });
    const router = renderCustomer("/audit/evidence", ["audit.evidence.read"], ["owner"], fetcher);

    expect(await screen.findByText("cycle.first")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("cycle.second")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_cursor_chain");
    expect(screen.queryByText("cycle.invalid")).not.toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Audit evidence pages" })).toHaveTextContent("Page 3");
    expect(fetcher).toHaveBeenCalledTimes(3);
    router.dispose();
  });

  it("hata sonrası aynı cursor'ı güvenle retry eder ve geri geçmişini çoğaltmaz", async () => {
    const user = userEvent.setup();
    let cursorAttempts = 0;
    const calls: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const requestUrl = String(input);
      calls.push(requestUrl);
      const cursor = new URL(requestUrl).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [teamItem("Başlangıç rolü")], next_cursor: CURSOR_A });
      cursorAttempts += 1;
      if (cursorAttempts === 1) {
        return jsonResponse({
          error: {
            code: "team_page_unavailable",
            message: "private database diagnostic",
            request_id: ITEM_ID,
            retryable: true,
            details: {},
          },
        }, 503);
      }
      return jsonResponse({ items: [teamItem("Kurtarılan rol")] });
    });
    const router = renderCustomer("/settings/team", ["settings.team.read"], ["owner"], fetcher);

    expect(await screen.findByText("Başlangıç rolü")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("team_page_unavailable");
    expect(screen.queryByText("private database diagnostic")).not.toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Team member pages" })).toHaveTextContent("Page 2");

    const retry = screen.getByRole("button", { name: "Retry this page" });
    act(() => {
      fireEvent.click(retry);
      fireEvent.click(retry);
    });
    expect(await screen.findByText("Kurtarılan rol")).toBeInTheDocument();
    expect(cursorAttempts).toBe(2);

    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("Başlangıç rolü")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Team member pages" })).toHaveTextContent("Page 1");
    const cursorUrl = runtimeConfig.apiBaseUrl + "/v1/settings/team?limit=100&cursor=" + CURSOR_A;
    expect(calls.filter((url) => url === cursorUrl)).toHaveLength(2);
    router.dispose();
  });

  it("AbortSignal'i önemsemeyen eski client'ın geç başarısının yeni generation'ı ezmesine izin vermez", async () => {
    let resolveOld!: (response: Response) => void;
    const oldResponse = new Promise<Response>((resolve) => { resolveOld = resolve; });
    let oldSignal: AbortSignal | null | undefined;
    const oldFetcher = vi.fn<typeof fetch>(async (_input, init) => {
      oldSignal = init?.signal;
      return await oldResponse;
    });
    const newFetcher = vi.fn<typeof fetch>(async () =>
      jsonResponse({ items: [auditItem("new.generation")] }));
    const session = {
      tenantId: TENANT_ID,
      credential: "bearer" as const,
      permissions: ["audit.evidence.read"],
      roles: ["owner"],
    };
    const oldClient = new ContractClient({ baseUrl: runtimeConfig.apiBaseUrl, session, fetcher: oldFetcher });
    const newClient = new ContractClient({ baseUrl: runtimeConfig.apiBaseUrl, session, fetcher: newFetcher });
    const view = render(<CustomerWorkspace routeId="audit-evidence" client={oldClient} />);

    await waitFor(() => expect(oldFetcher).toHaveBeenCalledTimes(1));
    view.rerender(<CustomerWorkspace routeId="audit-evidence" client={newClient} />);
    expect(await screen.findByText("new.generation")).toBeInTheDocument();
    expect(oldSignal?.aborted).toBe(true);

    await act(async () => {
      resolveOld(jsonResponse({ items: [auditItem("old.stale.success")] }));
      await oldResponse;
    });
    expect(screen.getByText("new.generation")).toBeInTheDocument();
    expect(screen.queryByText("old.stale.success")).not.toBeInTheDocument();
    expect(newFetcher).toHaveBeenCalledTimes(1);
  });
  it("inbound self-reference cursor'ını reddeder, aynı sayfayı retry eder ve önceki sayfaya döner", async () => {
    const user = userEvent.setup();
    let cursorAttempts = 0;
    const calls: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const requestUrl = String(input);
      calls.push(requestUrl);
      const cursor = new URL(requestUrl).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [inboundItem("inbound.self.first")], next_cursor: CURSOR_A });
      cursorAttempts += 1;
      return cursorAttempts === 1
        ? jsonResponse({ items: [inboundItem("inbound.self.invalid")], next_cursor: CURSOR_A })
        : jsonResponse({ items: [inboundItem("inbound.self.recovered")] });
    });
    const router = renderCustomer("/inbound", ["messages.inbound.read"], ["reporter"], fetcher);

    expect(await screen.findByText("inbound.self.first")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_cursor_chain");
    expect(screen.queryByText("inbound.self.invalid")).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(CURSOR_A);

    await user.click(screen.getByRole("button", { name: "Retry this page" }));
    expect(await screen.findByText("inbound.self.recovered")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Inbound message pages" })).toHaveTextContent("Page 2");

    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("inbound.self.first")).toBeInTheDocument();
    const cursorUrl = runtimeConfig.apiBaseUrl + "/v1/inbound?limit=50&cursor=" + CURSOR_A;
    expect(calls.filter((url) => url === cursorUrl)).toHaveLength(2);
    router.dispose();
  });

  it("inbound aktif geçmişine dönen cursor cycle'ını fail-closed reddeder", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [inboundItem("inbound.cycle.first")], next_cursor: CURSOR_A });
      if (cursor === CURSOR_A) return jsonResponse({ items: [inboundItem("inbound.cycle.second")], next_cursor: CURSOR_B });
      return jsonResponse({ items: [inboundItem("inbound.cycle.invalid")], next_cursor: CURSOR_A });
    });
    const router = renderCustomer("/inbound", ["messages.inbound.read"], ["reporter"], fetcher);

    expect(await screen.findByText("inbound.cycle.first")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("inbound.cycle.second")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_cursor_chain");
    expect(screen.queryByText("inbound.cycle.invalid")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Next" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Previous" })).toBeEnabled();
    expect(fetcher).toHaveBeenCalledTimes(3);
    router.dispose();
  });

  it("AbortSignal'i yok sayan eski inbound başarısının yeni client generation'ını ezmesini önler", async () => {
    let resolveOld!: (response: Response) => void;
    const oldResponse = new Promise<Response>((resolve) => { resolveOld = resolve; });
    let oldSignal: AbortSignal | null | undefined;
    const oldFetcher = vi.fn<typeof fetch>(async (_input, init) => {
      oldSignal = init?.signal;
      return await oldResponse;
    });
    const newFetcher = vi.fn<typeof fetch>(async (input) => {
      expect(String(input)).toBe(runtimeConfig.apiBaseUrl + "/v1/inbound?limit=50");
      return jsonResponse({ items: [inboundItem("inbound.new.generation")] });
    });
    const session = {
      tenantId: TENANT_ID,
      credential: "bearer" as const,
      permissions: ["messages.inbound.read"],
      roles: ["reporter"],
    };
    const oldClient = new ContractClient({ baseUrl: runtimeConfig.apiBaseUrl, session, fetcher: oldFetcher });
    const newClient = new ContractClient({ baseUrl: runtimeConfig.apiBaseUrl, session, fetcher: newFetcher });
    const view = render(<CustomerWorkspace routeId="inbound" client={oldClient} />);

    await waitFor(() => expect(oldFetcher).toHaveBeenCalledTimes(1));
    view.rerender(<CustomerWorkspace routeId="inbound" client={newClient} />);
    expect(await screen.findByText("inbound.new.generation")).toBeInTheDocument();
    expect(oldSignal?.aborted).toBe(true);

    await act(async () => {
      resolveOld(jsonResponse({ items: [inboundItem("inbound.old.stale")] }));
      await oldResponse;
    });
    expect(screen.getByText("inbound.new.generation")).toBeInTheDocument();
    expect(screen.queryByText("inbound.old.stale")).not.toBeInTheDocument();
    expect(newFetcher).toHaveBeenCalledTimes(1);
  });
  it("inbound loading sırasında senkron çift navigasyonu tek cursor isteğine kilitler", async () => {
    let resolveNext!: (response: Response) => void;
    const nextResponse = new Promise<Response>((resolve) => { resolveNext = resolve; });
    let callCount = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      callCount += 1;
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === null) return jsonResponse({ items: [inboundItem("inbound.lock.first")], next_cursor: CURSOR_A });
      return await nextResponse;
    });
    const router = renderCustomer("/inbound", ["messages.inbound.read"], ["reporter"], fetcher);

    expect(await screen.findByText("inbound.lock.first")).toBeInTheDocument();
    const section = screen.getByRole("heading", { name: "Inbound message actions" }).closest("section");
    const navigation = screen.getByRole("navigation", { name: "Inbound message pages" });
    const controls = within(navigation);
    const next = controls.getByRole("button", { name: "Next" });
    act(() => {
      fireEvent.click(next);
      fireEvent.click(next);
    });

    expect(callCount).toBe(2);
    expect(section).toHaveAttribute("aria-busy", "true");
    expect(next).toBeDisabled();
    expect(controls.getByRole("button", { name: "Previous" })).toBeDisabled();

    await act(async () => {
      resolveNext(jsonResponse({ items: [inboundItem("inbound.lock.second")] }));
      await nextResponse;
    });
    expect(await screen.findByText("inbound.lock.second")).toBeInTheDocument();
    expect(section).toHaveAttribute("aria-busy", "false");
    expect(controls.getByRole("button", { name: "Previous" })).toBeEnabled();
    router.dispose();
  });
});
