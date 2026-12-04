import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, RouterProvider, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { AppShell } from "../../components/AppShell";
import { getRouteById } from "../../routes/manifest";
import { createAppRouter } from "../../routes/router";
import type { TenantSession } from "../onboarding/api-client";
import { ContractClient } from "./contract-client";
import { ConsentsWorkspace } from "./Phase4Workspaces";
import { RouteModulePage } from "./RouteModulePage";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const BRAND_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const HEADER_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";
const TEMPLATE_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd0";
const VERSION_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
const SEGMENT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd2";
const CAMPAIGN_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd3";
const REVIEW_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd4";
const OTHER_TEMPLATE_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd5";
const EXPANSION_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd6";
const SNAPSHOT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd7";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function renderRoute(path: string, session: TenantSession, fetcher: typeof fetch) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter({ authorizedTenantSession: session, tenantFetcher: fetcher });
  render(<RuntimeConfigProvider value={runtimeConfig}><RouterProvider router={router} /></RuntimeConfigProvider>);
  return router;
}

function LocationProbe() {
  const location = useLocation();
  return <output aria-label="Etkin konum">{location.pathname}{location.search}</output>;
}

function renderCampaignModule(
  routeId: "campaigns" | "campaign-new",
  path: string,
  session: TenantSession,
  fetcher: typeof fetch,
) {
  return render(
    <RuntimeConfigProvider value={runtimeConfig}>
      <MemoryRouter initialEntries={[path]}>
        <AppShell authorizedTenantSession={session} tenantFetcher={fetcher}>
          <RouteModulePage route={getRouteById(routeId)} />
        </AppShell>
        <LocationProbe />
      </MemoryRouter>
    </RuntimeConfigProvider>,
  );
}

function tenantSession(permissions: readonly string[], roles: readonly string[]): TenantSession {
  return { tenantId: TENANT_ID, credential: "bearer", permissions, roles };
}

function campaign(state: string, version = 3) {
  return {
    id: CAMPAIGN_ID, brand_id: BRAND_ID, sender_header_id: HEADER_ID,
    template_version_id: VERSION_ID, authorization_session_id: TEMPLATE_ID,
    name: "Ağustos Kampanyası", message_class: "commercial", timezone: "Europe/Istanbul",
    state, review_required: true, requested_rate_tps: 100, version,
    created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
  };
}

function campaignExpansion(overrides: Readonly<Record<string, unknown>> = {}) {
  return {
    id: EXPANSION_ID, campaign_id: CAMPAIGN_ID, snapshot_id: SNAPSHOT_ID, segment_version_id: SEGMENT_ID,
    status: "running", material_hash: "b".repeat(64), scanned_count: 17, total_count: 15,
    eligible_count: 12, suppressed_count: 2, invalid_count: 1, attempt_count: 1,
    created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
    ...overrides,
  };
}

function suppressionRecord(overrides: Readonly<Record<string, unknown>> = {}) {
  return {
    id: REVIEW_ID, reason_code: "manual_block", source: "manual",
    starts_at: "2026-08-24T20:00:00Z", status: "active",
    created_at: "2026-08-24T20:00:00Z",
    ...overrides,
  };
}

function templateDetail(reviewStatus: "draft" | "submit" | "approve" | "reject") {
  return {
    id: TEMPLATE_ID, brand_id: BRAND_ID, name: "Bilgilendirme Şablonu",
    message_class: "informational", status: reviewStatus === "approve" ? "active" : "draft",
    current_version: 1,
    version: {
      id: VERSION_ID, version: 1, message_class: "informational",
      policy_version: "policy-2026-08", review_status: reviewStatus,
      created_at: "2026-08-24T20:00:00Z",
    },
    created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
  };
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  window.history.replaceState({}, "", "/");
});

describe("Phase 4 API bağlı iş alanları", () => {
  it("API hata gövdesini serbest metin taşımadan erişilebilir hata durumuna çevirir", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      error: { code: "service_unavailable", message: "secret +905551112233" },
    }, 503));
    const router = renderRoute("/templates", tenantSession(["templates.read"], ["campaign_manager"]), fetcher);
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("service_unavailable");
    expect(alert).not.toHaveTextContent("+905551112233");
    router.dispose();
  });

  it("şablon listesini canlı yükler ve manage izni yokken mutation'ı kapatır", async () => {
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      return jsonResponse({ items: [{
        id: TEMPLATE_ID, brand_id: BRAND_ID, name: "Bilgilendirme Şablonu",
        message_class: "informational", status: "draft", current_version: 0,
        created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      }] });
    });
    const router = renderRoute("/templates", tenantSession(["templates.read"], ["campaign_manager"]), fetcher);

    expect(await screen.findByText("Bilgilendirme Şablonu")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create draft" })).toBeDisabled();
    expect(screen.getAllByText(/templates\.manage/).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByLabelText(/tenant/i)).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("seçili şablonun canlı ayrıntısını bekler ve yalnız submit durumundaki sürüm için gerçek onay mutation'ı açar", async () => {
    const user = userEvent.setup();
    let resolveInitialDetail: ((response: Response) => void) | undefined;
    const initialDetail = new Promise<Response>((resolve) => { resolveInitialDetail = resolve; });
    let detailReads = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname === `/v1/templates/${TEMPLATE_ID}`) {
        detailReads += 1;
        if (detailReads === 1) return await initialDetail;
        return jsonResponse(templateDetail("approve"));
      }
      if (url.pathname.endsWith(`/versions/${VERSION_ID}/decision`)) {
        expect(init?.method).toBe("POST");
        expect(headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(body).toEqual({
          decision: "approve", reason_code: "content_review",
          reason_text: "Bağımsız içerik incelemesi tamamlandı.", policy_version: "policy-2026-08",
        });
        expect(body).not.toHaveProperty("tenant_id");
        return jsonResponse({
          id: REVIEW_ID, template_id: TEMPLATE_ID, version_id: VERSION_ID,
          decision: "approve", reason_code: "content_review", policy_version: "policy-2026-08",
          created_at: "2026-08-24T20:02:00Z",
        });
      }
      return jsonResponse({ items: [{
        id: TEMPLATE_ID, brand_id: BRAND_ID, name: "Bilgilendirme Şablonu",
        message_class: "informational", status: "draft", current_version: 1,
        created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      }] });
    });
    const router = renderRoute("/templates", tenantSession([
      "templates.read", "templates.approve",
    ], ["campaign_manager"]), fetcher);

    expect(await screen.findByText("Bilgilendirme Şablonu")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Select" }));
    expect(await screen.findByText("Loading live details for the selected template from secure source…"))
      .toBeInTheDocument();
    resolveInitialDetail?.(jsonResponse(templateDetail("submit")));

    expect(await screen.findByText("Live review status:")).toHaveTextContent("submit");
    expect(screen.getByRole("button", { name: "Submit for review" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Apply decision" })).toBeEnabled();
    await user.type(screen.getByLabelText("Reason description"), "Bağımsız içerik incelemesi tamamlandı.");
    await user.type(screen.getByLabelText("Policy version", { selector: "#template-review-policy" }), "policy-2026-08");
    await user.click(screen.getByRole("button", { name: "Apply decision" }));

    expect(await screen.findByText("Template version approved.")).toBeInTheDocument();
    await waitFor(() => expect(detailReads).toBe(2));
    expect((await screen.findAllByText("approve")).length).toBeGreaterThanOrEqual(1);
    expect(fetcher.mock.calls.some(([input, init]) =>
      new URL(String(input)).pathname.endsWith(`/versions/${VERSION_ID}/decision`) && init?.method === "POST"))
      .toBe(true);
    router.dispose();
  });

  it("şablon ayrıntısı doğrulanamazsa hata metnini redakte eder ve tüm seçili mutation'ları fail-closed kapatır", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname === `/v1/templates/${TEMPLATE_ID}`) {
        return jsonResponse({
          error: { code: "detail_unavailable", message: "secret +905551112233" },
        }, 503);
      }
      return jsonResponse({ items: [{
        id: TEMPLATE_ID, brand_id: BRAND_ID, name: "Bilgilendirme Şablonu",
        message_class: "informational", status: "draft", current_version: 1,
        created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      }] });
    });
    const router = renderRoute("/templates", tenantSession([
      "templates.read", "templates.manage", "templates.approve",
    ], ["campaign_manager"]), fetcher);

    expect(await screen.findByText("Bilgilendirme Şablonu")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Select" }));
    const alerts = await screen.findAllByRole("alert");
    expect(alerts.some((alert) => alert.textContent?.includes("detail_unavailable"))).toBe(true);
    expect(alerts.every((alert) => !alert.textContent?.includes("+905551112233"))).toBe(true);
    expect(screen.queryByRole("button", { name: "Create immutable version" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Submit for review" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Apply decision" })).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("hızlı şablon değişiminde iptali yok sayan geç eski yanıtın yeni seçimi ezmesini engeller", async () => {
    const user = userEvent.setup();
    let resolveFirstDetail: ((response: Response) => void) | undefined;
    const firstDetail = new Promise<Response>((resolve) => { resolveFirstDetail = resolve; });
    const detailFor = (id: string, name: string) => ({
      id, brand_id: BRAND_ID, name, message_class: "informational",
      status: "draft", current_version: 0,
      created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
    });
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname === `/v1/templates/${TEMPLATE_ID}`) return await firstDetail;
      if (url.pathname === `/v1/templates/${OTHER_TEMPLATE_ID}`) {
        return jsonResponse(detailFor(OTHER_TEMPLATE_ID, "İkinci Şablon"));
      }
      return jsonResponse({ items: [
        detailFor(TEMPLATE_ID, "İlk Şablon"),
        detailFor(OTHER_TEMPLATE_ID, "İkinci Şablon"),
      ] });
    });
    const router = renderRoute("/templates", tenantSession([
      "templates.read", "templates.manage",
    ], ["campaign_manager"]), fetcher);

    expect(await screen.findByText("İlk Şablon")).toBeInTheDocument();
    const selectButtons = screen.getAllByRole("button", { name: "Select" });
    await user.click(selectButtons[0]!);
    await user.click(selectButtons[1]!);
    const detailSection = screen.getByRole("heading", { name: "Selected template details" }).closest("section");
    expect(detailSection).not.toBeNull();
    expect(await within(detailSection!).findByText("İkinci Şablon")).toBeInTheDocument();

    await act(async () => {
      resolveFirstDetail?.(jsonResponse(detailFor(TEMPLATE_ID, "İlk Şablon")));
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    await waitFor(() => expect(within(detailSection!).getByText("İkinci Şablon")).toBeInTheDocument());
    expect(within(detailSection!).queryByText("İlk Şablon")).not.toBeInTheDocument();
    router.dispose();
  });

  it("segment seçimini gerçek estimate endpoint'ine bağlar", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname.endsWith("/estimate")) {
        expect(init?.method).toBe("POST");
        return jsonResponse({
          segment_id: SEGMENT_ID, version_id: VERSION_ID, version: 1,
          estimated_count: 42, estimated_at: "2026-08-24T20:02:00Z",
        });
      }
      return jsonResponse({ items: [{
        id: SEGMENT_ID, name: "Aktif VIP", status: "active", current_version: 1,
        version: {
          id: VERSION_ID, segment_id: SEGMENT_ID, version: 1,
          rule_ast: { op: "in", field: "tag", values: ["vip"] },
          estimated_count: 40, created_at: "2026-08-24T20:00:00Z",
        },
        created_at: "2026-08-24T20:00:00Z", updated_at: "2026-08-24T20:01:00Z",
      }] });
    });
    const router = renderRoute("/segments", tenantSession(["segments.read", "segments.manage"], ["campaign_manager"]), fetcher);
    expect(await screen.findByText("Aktif VIP")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Select" }));
    await user.click(screen.getByRole("button", { name: "Run live estimate" }));
    expect(await screen.findByText(/42 contacts/)).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(3);
    router.dispose();
  });

  it("kampanya durum filtresini allowlist query'ye ve yeni kampanya formunu create endpoint'ine bağlar", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname === "/v1/campaigns" && init?.method === "POST") {
        const body = JSON.parse(String(init.body)) as Record<string, unknown>;
        expect(body).not.toHaveProperty("tenant_id");
        return jsonResponse(campaign("draft", 1), 201);
      }
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      if (url.pathname.startsWith("/v1/campaigns/") && init?.method === "GET") return jsonResponse(campaign("draft", 1));
      return jsonResponse({ items: [campaign(url.searchParams.get("state") ?? "draft")] });
    });
    const listView = renderCampaignModule("campaigns", "/campaigns", tenantSession(["campaigns.read", "campaigns.manage"], ["campaign_manager"]), fetcher);
    expect(await screen.findByText("Ağustos Kampanyası")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Campaign state"), "approved");
    await user.click(screen.getByRole("button", { name: "Apply filter" }));
    await waitFor(() => expect(fetcher.mock.calls.some(([input]) => String(input).includes("state=approved"))).toBe(true));
    expect(screen.getByLabelText("Etkin konum")).toHaveTextContent("/campaigns?state=approved");
    listView.unmount();
    cleanup();

    renderCampaignModule("campaign-new", "/campaigns/new", tenantSession(["campaigns.read", "campaigns.manage"], ["campaign_manager"]), fetcher);
    await user.type(screen.getByLabelText("Brand ID"), BRAND_ID);
    await user.type(screen.getByLabelText("Sender header ID"), HEADER_ID);
    await user.type(screen.getByLabelText("Approved template version ID"), VERSION_ID);
    await user.type(screen.getByLabelText("Authorization session ID"), TEMPLATE_ID);
    await user.type(screen.getByLabelText("Campaign name"), "Ağustos Kampanyası");
    await user.click(screen.getByRole("button", { name: "Create draft" }));
    await waitFor(() => expect(screen.getByLabelText("Etkin konum")).toHaveTextContent(`/campaigns/${CAMPAIGN_ID}`));
  });

  it("kampanya ayrıntısında snapshot'ı gösterir ve dört-göz onayını sürüm kilidiyle uygular", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) return jsonResponse({ error: { code: "not_found" } }, 404);
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({
        id: SEGMENT_ID, campaign_id: CAMPAIGN_ID, segment_version_id: SEGMENT_ID,
        template_version_id: VERSION_ID, policy_version: "p1", price_version: "price1",
        total_count: 50, eligible_count: 45, suppressed_count: 3, invalid_count: 2,
        finalized_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:00Z",
      });
      if (url.pathname.endsWith("/approve")) {
        expect(JSON.parse(String(init?.body))).toMatchObject({ expected_version: 3 });
        return jsonResponse(campaign("approved", 4));
      }
      return jsonResponse(campaign("ready_for_review"));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage", "campaigns.approve", "campaigns.test_send",
    ], ["campaign_manager"]), fetcher);

    expect(await screen.findByText("50")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Decision rationale"), "Dört göz kontrolü tamamlandı.");
    await user.click(screen.getByRole("button", { name: "Approve" }));
    expect(await screen.findByText("Campaign approved.")).toBeInTheDocument();
    expect((await screen.findAllByText("approved")).length).toBeGreaterThanOrEqual(1);
    router.dispose();
  });

  it("kampanya yöneticisi boş snapshot durumundan gerçek finalize RPC'sini çalıştırır", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname.endsWith("/snapshot/finalize")) {
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        expect(body).toEqual({ segment_version_id: SEGMENT_ID, expected_version: 3 });
        expect(body).not.toHaveProperty("tenant_id");
        return jsonResponse({
          id: TEMPLATE_ID, campaign_id: CAMPAIGN_ID, segment_version_id: SEGMENT_ID,
          template_version_id: VERSION_ID, policy_version: "p1", price_version: "price1",
          total_count: 12, eligible_count: 10, suppressed_count: 1, invalid_count: 1,
          finalized_at: "2026-08-24T20:00:00Z", created_at: "2026-08-24T20:00:00Z",
        }, 201);
      }
      if (url.pathname.endsWith("/submit-review")) {
        expect(JSON.parse(String(init?.body))).toMatchObject({
          expected_version: 3,
          policy_version: "p1",
        });
        return jsonResponse(campaign("ready_for_review", 5));
      }
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      if (url.pathname.endsWith("/snapshot/expansions")) return jsonResponse({ error: { code: "not_found" } }, 404);
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    expect(await screen.findByText(/No finalized recipient snapshot yet/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Segment version ID"), SEGMENT_ID);
    await user.click(screen.getByRole("button", { name: "Finalize recipient snapshot" }));
    expect(await screen.findByText("Recipient snapshot finalized immutably.")).toBeInTheDocument();
    expect(screen.getByText("12")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Policy version"), "p1");
    await user.click(screen.getByRole("button", { name: "Submit for review" }));
    expect(await screen.findByText("Campaign submitted for independent review.")).toBeInTheDocument();
    router.dispose();
  });
  it("asenkron expansion enqueue işlemini PII'siz gösterir ve pending iken duplicate submit'i engeller", async () => {
    const user = userEvent.setup();
    let failEnqueueBody: () => void = () => undefined;
    const pendingEnqueue = new Response(new ReadableStream<Uint8Array>({
      start(controller) {
        failEnqueueBody = () => controller.error(new TypeError("committed response body lost"));
      },
    }), { status: 202, headers: { "Content-Type": "application/json" } });
    let enqueueCalls = 0;
    const idempotencyKeys: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        if (init?.method === "POST") {
          enqueueCalls += 1;
          expect(url.pathname).toBe(`/v1/campaigns/${CAMPAIGN_ID}/snapshot/expansions`);
          idempotencyKeys.push(new Headers(init.headers).get("Idempotency-Key") ?? "");
          expect(idempotencyKeys.at(-1)).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
          expect(JSON.parse(String(init.body))).toEqual({ segment_version_id: SEGMENT_ID, expected_version: 3 });
          if (enqueueCalls === 1) return pendingEnqueue;
          return jsonResponse(campaignExpansion({
            status: "queued", scanned_count: 0, total_count: 0, eligible_count: 0,
            suppressed_count: 0, invalid_count: 0, attempt_count: 0,
          }), 202);
        }
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    const heading = await screen.findByRole("heading", { name: "Asynchronous recipient expansion" });
    const section = heading.closest("section");
    expect(section).not.toBeNull();
    await user.type(within(section!).getByLabelText("Expansion segment version ID"), SEGMENT_ID);
    const enqueueButton = within(section!).getByRole("button", { name: "Queue expansion" });
    await user.dblClick(enqueueButton);
    await waitFor(() => expect(enqueueCalls).toBe(1));
    expect(section).toHaveAttribute("aria-busy", "true");
    expect(enqueueButton).toBeDisabled();

    await act(async () => { failEnqueueBody(); });
    expect(await screen.findByText(/Failed to queue recipient expansion/)).toBeInTheDocument();
    expect(enqueueButton).toBeEnabled();
    await user.click(enqueueButton);
    expect(await screen.findByText("Asynchronous recipient expansion queued.")).toBeInTheDocument();
    expect(enqueueCalls).toBe(2);
    expect(idempotencyKeys[1]).toBe(idempotencyKeys[0]);
    expect(within(section!).getByText("queued")).toBeInTheDocument();
    expect(within(section!).getByLabelText("Material hash")).toHaveTextContent("b".repeat(64));
    expect(section).not.toHaveTextContent("+905551112233");
    router.dispose();
  });

  it("definitive 4xx sonrası farklı logical enqueue için yeni key üretir", async () => {
    const user = userEvent.setup();
    const keys: string[] = [];
    let posts = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        if (init?.method !== "POST") return jsonResponse({ error: { code: "not_found" } }, 404);
        posts += 1;
        keys.push(new Headers(init.headers).get("Idempotency-Key") ?? "");
        if (posts === 1) return jsonResponse({ error: { code: "version_conflict" } }, 409);
        return jsonResponse(campaignExpansion({
          segment_version_id: OTHER_TEMPLATE_ID, status: "queued", scanned_count: 0,
          total_count: 0, eligible_count: 0, suppressed_count: 0, invalid_count: 0, attempt_count: 0,
        }), 202);
      }
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    const field = await screen.findByLabelText("Expansion segment version ID");
    await user.type(field, SEGMENT_ID);
    const button = screen.getByRole("button", { name: "Queue expansion" });
    await user.click(button);
    expect(await screen.findByText(/Failed to queue recipient expansion: version_conflict/)).toBeInTheDocument();
    await user.clear(field);
    await user.type(field, OTHER_TEMPLATE_ID);
    await user.click(button);
    expect(await screen.findByText("Asynchronous recipient expansion queued.")).toBeInTheDocument();
    expect(posts).toBe(2);
    expect(keys[1]).not.toBe(keys[0]);
    router.dispose();
  });
  it("matching GET reconciliation pending enqueue key'ini temizler", async () => {
    const user = userEvent.setup();
    const keys: string[] = [];
    let expansionGets = 0;
    let posts = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        if (init?.method === "POST") {
          posts += 1;
          keys.push(new Headers(init.headers).get("Idempotency-Key") ?? "");
          if (posts === 1) throw new TypeError("committed response lost");
          return jsonResponse(campaignExpansion({
            status: "queued", scanned_count: 0, total_count: 0, eligible_count: 0,
            suppressed_count: 0, invalid_count: 0, attempt_count: 0,
          }), 202);
        }
        expansionGets += 1;
        if (expansionGets === 2) {
          return jsonResponse(campaignExpansion({
            status: "queued", scanned_count: 0, total_count: 0, eligible_count: 0,
            suppressed_count: 0, invalid_count: 0, attempt_count: 0,
          }));
        }
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await user.type(await screen.findByLabelText("Expansion segment version ID"), SEGMENT_ID);
    await user.click(screen.getByRole("button", { name: "Queue expansion" }));
    expect(await screen.findByText(/Failed to queue recipient expansion/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("queued")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Refresh" }));
    await user.click(await screen.findByRole("button", { name: "Queue expansion" }));
    expect(await screen.findByText("Asynchronous recipient expansion queued.")).toBeInTheDocument();
    expect(keys).toHaveLength(2);
    expect(keys[1]).not.toBe(keys[0]);
    router.dispose();
  });
  it("running expansion için gerekçeli exact cancel çağrısını tek kez gönderir", async () => {
    const user = userEvent.setup();
    let rejectCancel: (reason: unknown) => void = () => undefined;
    const pendingCancel = new Promise<Response>((_resolve, reject) => { rejectCancel = reject; });
    let cancelCalls = 0;
    const idempotencyKeys: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith(`/snapshot/expansions/${EXPANSION_ID}/cancel`)) {
        cancelCalls += 1;
        expect(init?.method).toBe("POST");
        const idempotencyKey = new Headers(init?.headers).get("Idempotency-Key") ?? "";
        idempotencyKeys.push(idempotencyKey);
        expect(idempotencyKey).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
        expect(JSON.parse(String(init?.body))).toEqual({ reason_code: "fraud_review" });
        if (cancelCalls === 1) return await pendingCancel;
        return jsonResponse(campaignExpansion({
          status: "cancel_requested", cancellation_reason: "fraud_review",
        }));
      }
      if (url.pathname.endsWith("/snapshot/expansions")) return jsonResponse(campaignExpansion());
      if (url.pathname.endsWith("/snapshot")) return jsonResponse({ error: { code: "not_found" } }, 404);
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    const heading = await screen.findByRole("heading", { name: "Asynchronous recipient expansion" });
    const section = heading.closest("section");
    expect(section).not.toBeNull();
    expect(await within(section!).findByText("running")).toBeInTheDocument();
    expect(within(section!).getByText("17")).toBeInTheDocument();
    const reason = within(section!).getByLabelText("Cancellation reason code");
    await user.clear(reason);
    await user.type(reason, "fraud_review");
    const cancelButton = within(section!).getByRole("button", { name: "Cancel expansion" });
    await user.dblClick(cancelButton);
    await waitFor(() => expect(cancelCalls).toBe(1));
    expect(section).toHaveAttribute("aria-busy", "true");
    expect(cancelButton).toBeDisabled();

    await act(async () => { rejectCancel(new TypeError("committed response lost")); });
    expect(await screen.findByText(/Failed to cancel recipient expansion/)).toBeInTheDocument();
    expect(cancelButton).toBeEnabled();
    await user.click(cancelButton);
    expect(await screen.findByText("Asynchronous recipient expansion cancellation requested.")).toBeInTheDocument();
    expect(cancelCalls).toBe(2);
    expect(idempotencyKeys[1]).toBe(idempotencyKeys[0]);
    expect(within(section!).getByText("cancel_requested")).toBeInTheDocument();
    expect(within(section!).getByText("fraud_review")).toBeInTheDocument();
    router.dispose();
  });

  it("başka kampanya mutation'ı sürerken expansion aksiyonunu kilitler", async () => {
    const user = userEvent.setup();
    let resolveCampaignCancel: (response: Response) => void = () => undefined;
    const pendingCampaignCancel = new Promise<Response>((resolve) => {
      resolveCampaignCancel = resolve;
    });
    let campaignCancelCalls = 0;
    let expansionCancelCalls = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith(`/snapshot/expansions/${EXPANSION_ID}/cancel`)) {
        expansionCancelCalls += 1;
        return jsonResponse(campaignExpansion({ status: "cancel_requested" }));
      }
      if (url.pathname === `/v1/campaigns/${CAMPAIGN_ID}/cancel`) {
        campaignCancelCalls += 1;
        expect(init?.method).toBe("POST");
        return await pendingCampaignCancel;
      }
      if (url.pathname.endsWith("/snapshot/expansions")) {
        return jsonResponse(campaignExpansion({ status: "running" }));
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    const expansionSection = (await screen.findByRole("heading", {
      name: "Asynchronous recipient expansion",
    })).closest("section");
    const operationSection = screen.getByRole("heading", { name: "Execution control" }).closest("section");
    expect(expansionSection).not.toBeNull();
    expect(operationSection).not.toBeNull();
    const campaignCancel = within(operationSection!).getByRole("button", { name: "Cancel" });
    const expansionCancel = within(expansionSection!).getByRole("button", { name: "Cancel expansion" });

    await user.click(campaignCancel);
    await waitFor(() => expect(campaignCancelCalls).toBe(1));
    expect(expansionCancel).toBeDisabled();
    await user.click(expansionCancel);
    expect(expansionCancelCalls).toBe(0);

    await act(async () => {
      resolveCampaignCancel(jsonResponse(campaign("cancelled", 4)));
    });
    await waitFor(() => expect(campaignCancel).toBeDisabled());
    router.dispose();
  });

  it("expansion mutation sürerken review/schedule/operate/test/finalize handler'larını kilitler", async () => {
    const user = userEvent.setup();
    let resolveExpansionCancel: (response: Response) => void = () => undefined;
    const pendingExpansionCancel = new Promise<Response>((resolve) => {
      resolveExpansionCancel = resolve;
    });
    let expansionCancelPosts = 0;
    const otherCampaignPosts: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith(`/snapshot/expansions/${EXPANSION_ID}/cancel`)) {
        expansionCancelPosts += 1;
        return await pendingExpansionCancel;
      }
      if (url.pathname.endsWith("/snapshot/expansions")) {
        return jsonResponse(campaignExpansion({ status: "running" }));
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      if (init?.method === "POST") {
        otherCampaignPosts.push(url.pathname);
        return jsonResponse(campaign("draft", 4));
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage", "campaigns.approve", "campaigns.test_send",
    ], ["campaign_manager"]), fetcher);

    const expansionSection = (await screen.findByRole("heading", {
      name: "Asynchronous recipient expansion",
    })).closest("section");
    expect(expansionSection).not.toBeNull();
    await user.click(within(expansionSection!).getByRole("button", {
      name: "Cancel expansion",
    }));
    await waitFor(() => expect(expansionCancelPosts).toBe(1));

    const finalizeButton = screen.getByRole("button", { name: "Finalize recipient snapshot" });
    const reviewButton = screen.getByRole("button", { name: "Submit for review" });
    const approveButton = screen.getByRole("button", { name: "Approve" });
    const rejectButton = screen.getByRole("button", { name: "Reject" });
    const scheduleButton = screen.getByRole("button", { name: "Schedule approved campaign" });
    const operationButton = screen.getByRole("button", { name: "Cancel" });
    const testButton = screen.getByRole("button", { name: "Send test" });
    for (const button of [
      finalizeButton, reviewButton, approveButton, rejectButton,
      scheduleButton, operationButton, testButton,
    ]) expect(button).toBeDisabled();

    const finalizeForm = screen.getByLabelText("Segment version ID").closest("form");
    const scheduleForm = screen.getByLabelText("Send time").closest("form");
    const testForm = screen.getByLabelText("Test recipient").closest("form");
    expect(finalizeForm).not.toBeNull();
    expect(scheduleForm).not.toBeNull();
    expect(testForm).not.toBeNull();

    fireEvent.submit(finalizeForm!);
    fireEvent.submit(scheduleForm!);
    fireEvent.submit(testForm!);
    for (const button of [reviewButton, approveButton, rejectButton, operationButton]) {
      (button as HTMLButtonElement).disabled = false;
      fireEvent.click(button);
    }
    await act(async () => { await Promise.resolve(); });
    expect(otherCampaignPosts).toEqual([]);

    await act(async () => {
      resolveExpansionCancel(jsonResponse(campaignExpansion({
        status: "cancel_requested",
        cancellation_reason: "operator_cancel",
      })));
    });
    expect(await screen.findByText("Asynchronous recipient expansion cancellation requested."))
      .toBeInTheDocument();
    router.dispose();
  });


  it("aktif expansion'ı bounded backoff ile poll eder ve terminal durumda durur", async () => {
    vi.useFakeTimers();
    let expansionReads = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        expansionReads += 1;
        return jsonResponse(campaignExpansion({
          status: expansionReads === 1 ? "queued" : expansionReads >= 6 ? "completed" : "running",
          ...(expansionReads === 1 ? {
            scanned_count: 0, total_count: 0, eligible_count: 0,
            suppressed_count: 0, invalid_count: 0, attempt_count: 0,
          } : {}),
        }));
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    const section = screen.getByRole("heading", { name: "Asynchronous recipient expansion" }).closest("section");
    expect(section).not.toBeNull();
    expect(within(section!).getByText("queued")).toBeInTheDocument();
    expect(expansionReads).toBe(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(within(section!).getByText("running")).toBeInTheDocument();
    expect(expansionReads).toBe(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(3_999); });
    expect(expansionReads).toBe(2);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(expansionReads).toBe(3);
    await act(async () => { await vi.advanceTimersByTimeAsync(7_999); });
    expect(expansionReads).toBe(3);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(expansionReads).toBe(4);
    await act(async () => { await vi.advanceTimersByTimeAsync(14_999); });
    expect(expansionReads).toBe(4);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(expansionReads).toBe(5);
    await act(async () => { await vi.advanceTimersByTimeAsync(14_999); });
    expect(expansionReads).toBe(5);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(within(section!).getByText("completed")).toBeInTheDocument();
    expect(expansionReads).toBe(6);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(expansionReads).toBe(6);
    cleanup();
    router.dispose();
  });
  it("30 tamamlanmış poll sonrası poll_exhausted olur ve yeniden poll etmez", async () => {
    vi.useFakeTimers();
    let expansionReads = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        expansionReads += 1;
        return jsonResponse(campaignExpansion({ status: "running" }));
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    expect(expansionReads).toBe(1);
    await act(async () => { await vi.runAllTimersAsync(); });
    const section = screen.getByRole("heading", { name: "Asynchronous recipient expansion" }).closest("section");
    expect(expansionReads).toBe(31);
    expect(within(section!).getByRole("alert")).toHaveTextContent("poll_exhausted");
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(expansionReads).toBe(31);
    cleanup();
    router.dispose();
  });
  it("poll farklı expansion kimliği döndürürse fail-closed durur", async () => {
    vi.useFakeTimers();
    let expansionReads = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        expansionReads += 1;
        return jsonResponse(campaignExpansion({
          status: "running",
          ...(expansionReads === 1 ? {} : { id: OTHER_TEMPLATE_ID }),
        }));
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    const section = screen.getByRole("heading", { name: "Asynchronous recipient expansion" }).closest("section");
    expect(expansionReads).toBe(2);
    expect(within(section!).getByRole("alert")).toHaveTextContent("invalid_response");
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(expansionReads).toBe(2);
    cleanup();
    router.dispose();
  });
  it("poll hatasında işi fail-closed gösterir ve yeniden poll etmez", async () => {
    vi.useFakeTimers();
    let expansionReads = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        expansionReads += 1;
        return expansionReads === 1
          ? jsonResponse(campaignExpansion({ status: "queued" }))
          : jsonResponse({ error: { code: "poll_failed" } }, 503);
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    const section = screen.getByRole("heading", { name: "Asynchronous recipient expansion" }).closest("section");
    expect(within(section!).getByText("queued")).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(expansionReads).toBe(2);
    expect(within(section!).getByRole("alert")).toHaveTextContent("poll_failed");
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(expansionReads).toBe(2);
    cleanup();
    router.dispose();
  });
  it("in-flight poll ile çakışmaz ve unmount sırasında isteği abort eder", async () => {
    vi.useFakeTimers();
    let expansionReads = 0;
    let pollSignal: AbortSignal | undefined;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/snapshot/expansions")) {
        expect(url.pathname).toBe(`/v1/campaigns/${CAMPAIGN_ID}/snapshot/expansions`);
        expansionReads += 1;
        if (expansionReads === 1) return jsonResponse(campaignExpansion({ status: "queued" }));
        pollSignal = init?.signal ?? undefined;
        return await new Promise<Response>((_resolve, reject) => {
          pollSignal?.addEventListener("abort", () => {
            reject(new DOMException("aborted", "AbortError"));
          }, { once: true });
        });
      }
      if (url.pathname.endsWith("/snapshot")) {
        return jsonResponse({ error: { code: "not_found" } }, 404);
      }
      return jsonResponse(campaign("draft", 3));
    });
    const router = renderRoute(`/campaigns/${CAMPAIGN_ID}`, tenantSession([
      "campaigns.read", "campaigns.manage",
    ], ["campaign_manager"]), fetcher);

    await act(async () => { await vi.advanceTimersByTimeAsync(0); });
    await act(async () => { await vi.advanceTimersByTimeAsync(2_000); });
    expect(expansionReads).toBe(2);
    expect(pollSignal?.aborted).toBe(false);
    await act(async () => { await vi.advanceTimersByTimeAsync(60_000); });
    expect(expansionReads).toBe(2);
    cleanup();
    expect(pollSignal?.aborted).toBe(true);
    router.dispose();
    await act(async () => { await Promise.resolve(); });
  });

  it("suppression yetkisi yokken ağ çağrısı yapmaz ve create/refresh aksiyonlarını kapatır", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read",
    ], ["compliance"]), fetcher);

    const createSection = (await screen.findByRole("heading", {
      name: "Create suppression",
    })).closest("section");
    const listSection = screen.getByRole("heading", {
      name: "PII-free suppression records",
    }).closest("section");
    expect(createSection).not.toBeNull();
    expect(listSection).not.toBeNull();
    await within(listSection!).findByText("No records");
    expect(fetcher).not.toHaveBeenCalled();
    expect(within(createSection!).getByRole("button", {
      name: "Create suppression",
    })).toBeDisabled();
    expect(within(listSection!).getByRole("button", { name: "Refresh" })).toBeDisabled();
    router.dispose();
  });

  it("suppression manuel refresh'ini aynı render'da ref-backed single-flight tutar", async () => {
    let resolveRefresh: (response: Response) => void = () => undefined;
    const pendingRefresh = new Promise<Response>((resolve) => {
      resolveRefresh = resolve;
    });
    let gets = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/v1/suppressions");
      expect(init?.method).toBe("GET");
      gets += 1;
      return gets === 1 ? jsonResponse({ items: [] }) : await pendingRefresh;
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "contacts.suppression.manage",
    ], ["compliance"]), fetcher);

    const listSection = (await screen.findByRole("heading", {
      name: "PII-free suppression records",
    })).closest("section");
    expect(listSection).not.toBeNull();
    await within(listSection!).findByText("No records");
    const refresh = within(listSection!).getByRole("button", { name: "Refresh" });
    act(() => {
      refresh.click();
      refresh.click();
    });
    await waitFor(() => expect(gets).toBe(2));
    expect(listSection).toHaveAttribute("aria-busy", "true");

    await act(async () => {
      resolveRefresh(jsonResponse({ items: [] }));
    });
    expect(await within(listSection!).findByText("No records")).toBeInTheDocument();
    expect(gets).toBe(2);
    router.dispose();
  });

  it("suppression listesini PII-free cursor sayfalarıyla yönetir", async () => {
    const user = userEvent.setup();
    const cursor = "n".repeat(65);
    let gets = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/v1/suppressions");
      expect(init?.method).toBe("GET");
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      gets += 1;
      if (gets === 2) {
        expect(url.searchParams.get("cursor")).toBe(cursor);
        return jsonResponse({ items: [] });
      }
      expect(url.searchParams.has("cursor")).toBe(false);
      return jsonResponse({ items: [suppressionRecord()], next_cursor: cursor });
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "contacts.suppression.manage",
    ], ["compliance"]), fetcher);

    const listHeading = await screen.findByRole("heading", {
      name: "PII-free suppression records",
    });
    const listSection = listHeading.closest("section");
    expect(listSection).not.toBeNull();
    const table = await within(listSection!).findByLabelText("Suppression metadata table");
    expect(within(table).getByText("manual_block")).toBeInTheDocument();
    expect(within(table).getByText("manual")).toBeInTheDocument();
    expect(within(table).getByText(`…${REVIEW_ID.slice(-8)}`)).toBeInTheDocument();
    expect(listSection).not.toHaveTextContent("+905551112233");
    expect(listSection).not.toHaveTextContent("msisdn_token");

    await user.click(within(listSection!).getByRole("button", { name: "Next" }));
    await waitFor(() => expect(gets).toBe(2));
    expect(within(listSection!).getByText("No records")).toBeInTheDocument();
    const firstPage = within(listSection!).getByRole("button", { name: "First page" });
    expect(firstPage).toBeEnabled();
    await user.click(firstPage);
    await waitFor(() => expect(gets).toBe(3));
    expect(await within(listSection!).findByLabelText("Suppression metadata table"))
      .toBeInTheDocument();
    router.dispose();
  });

  it("suppression create ve gerekçeli lift'i exact body ile tek kez gönderir", async () => {
    const user = userEvent.setup();
    const phone = "+905551112233";
    let resolveCreate: (response: Response) => void = () => undefined;
    const pendingCreate = new Promise<Response>((resolve) => { resolveCreate = resolve; });
    let resolveLift: (response: Response) => void = () => undefined;
    const pendingLift = new Promise<Response>((resolve) => { resolveLift = resolve; });
    let createPosts = 0;
    let liftPosts = 0;
    const createKeys: string[] = [];
    const liftKeys: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method === "GET") return jsonResponse({ items: [] });
      expect(headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
      if (url.pathname === "/v1/suppressions") {
        createPosts += 1;
        createKeys.push(headers.get("Idempotency-Key") ?? "");
        expect(JSON.parse(String(init?.body))).toEqual({
          msisdn: phone,
          reason_code: "fraud_block",
          source: "complaint",
          evidence_object_id: SNAPSHOT_ID,
        });
        expect(String(init?.body)).not.toContain(TENANT_ID);
        return await pendingCreate;
      }
      expect(url.pathname).toBe(`/v1/suppressions/${OTHER_TEMPLATE_ID}/lift`);
      liftPosts += 1;
      liftKeys.push(headers.get("Idempotency-Key") ?? "");
      expect(JSON.parse(String(init?.body))).toEqual({ reason_code: "manual_release" });
      return await pendingLift;
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "contacts.suppression.manage",
    ], ["compliance"]), fetcher);

    const listSection = (await screen.findByRole("heading", {
      name: "PII-free suppression records",
    })).closest("section");
    expect(listSection).not.toBeNull();
    await within(listSection!).findByText("No records");
    await user.type(screen.getByLabelText("Suppression recipient"), phone);
    const reason = screen.getByLabelText("Suppression reason code");
    await user.clear(reason);
    await user.type(reason, "fraud_block");
    await user.selectOptions(screen.getByLabelText("Suppression source"), "complaint");
    await user.type(screen.getByLabelText("Canonical evidence UUID"), SNAPSHOT_ID);
    const createButton = screen.getByRole("button", { name: "Create suppression" });
    await user.dblClick(createButton);
    await waitFor(() => expect(createPosts).toBe(1));
    expect(createButton).toBeDisabled();

    await act(async () => {
      resolveCreate(jsonResponse(suppressionRecord({
        id: OTHER_TEMPLATE_ID,
        reason_code: "fraud_block",
        source: "complaint",
      }), 201));
    });
    expect(await screen.findByText("PII-free suppression metadata record created."))
      .toBeInTheDocument();
    expect(createKeys).toHaveLength(1);
    expect(screen.queryByDisplayValue(phone)).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue(SNAPSHOT_ID)).not.toBeInTheDocument();
    expect(screen.queryByText(phone)).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Prepare lift" }));
    const liftReason = screen.getByLabelText("Lift reason code");
    expect(liftReason).toHaveValue("manual_release");
    const liftButton = screen.getByRole("button", { name: "Lift suppression" });
    await user.dblClick(liftButton);
    await waitFor(() => expect(liftPosts).toBe(1));
    expect(liftButton).toBeDisabled();

    await act(async () => {
      resolveLift(jsonResponse(suppressionRecord({
        id: OTHER_TEMPLATE_ID,
        reason_code: "fraud_block",
        source: "complaint",
        status: "lifted",
        lifted_at: "2026-08-24T21:00:00Z",
        lift_reason_code: "manual_release",
      })));
    });
    expect(await screen.findByText("Suppression lifted with recorded reason."))
      .toBeInTheDocument();
    expect(liftKeys).toHaveLength(1);
    expect(liftKeys[0]).not.toBe(createKeys[0]);
    expect(screen.queryByRole("button", { name: "Lift suppression" })).not.toBeInTheDocument();
    expect(screen.getByText("lifted")).toBeInTheDocument();
    expect(screen.getByText("manual_release")).toBeInTheDocument();
    router.dispose();
  });

  it("suppression body-stream loss retry'sinde key'i korur, definitive 4xx sonrası yeniler", async () => {
    const user = userEvent.setup();
    const keys: string[] = [];
    let posts = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (init?.method === "GET") return jsonResponse({ items: [] });
      expect(url.pathname).toBe("/v1/suppressions");
      posts += 1;
      keys.push(new Headers(init?.headers).get("Idempotency-Key") ?? "");
      if (posts === 1) {
        return new Response(new ReadableStream<Uint8Array>({
          start(controller) {
            controller.error(new TypeError("committed suppression response lost"));
          },
        }), { status: 201, headers: { "Content-Type": "application/json" } });
      }
      if (posts === 2) return jsonResponse(suppressionRecord(), 200);
      if (posts === 3) {
        return jsonResponse({ error: { code: "version_conflict", retryable: false } }, 409);
      }
      return jsonResponse(suppressionRecord(), 201);
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "contacts.suppression.manage",
    ], ["compliance"]), fetcher);

    await screen.findByRole("heading", { name: "Create suppression" });
    await user.type(screen.getByLabelText("Suppression recipient"), "+905551112233");
    await user.type(screen.getByLabelText("Canonical evidence UUID"), SNAPSHOT_ID);
    const button = screen.getByRole("button", { name: "Create suppression" });

    await user.click(button);
    expect(await screen.findByText("Failed to create suppression: invalid_response"))
      .toBeInTheDocument();
    await user.click(button);
    await waitFor(() => expect(posts).toBe(2));
    expect(screen.getByText("Failed to create suppression: invalid_response"))
      .toBeInTheDocument();
    expect(keys[1]).toBe(keys[0]);

    await user.click(button);
    expect(await screen.findByText("Failed to create suppression: version_conflict"))
      .toBeInTheDocument();
    expect(posts).toBe(3);
    expect(keys[2]).toBe(keys[0]);

    await user.click(button);
    expect(await screen.findByText("PII-free suppression metadata record created."))
      .toBeInTheDocument();
    expect(posts).toBe(4);
    expect(keys[3]).not.toBe(keys[0]);
    router.dispose();
  });

  it("suppression lift response loss retry'sinde key'i korur ve matching GET ile reconcile eder", async () => {
    const user = userEvent.setup();
    let gets = 0;
    let liftPosts = 0;
    const keys: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (init?.method === "GET") {
        gets += 1;
        return gets === 1
          ? jsonResponse({ items: [suppressionRecord()] })
          : jsonResponse({ items: [suppressionRecord({
            status: "lifted",
            lifted_at: "2026-08-24T21:00:00Z",
            lift_reason_code: "manual_release",
          })] });
      }
      expect(url.pathname).toBe(`/v1/suppressions/${REVIEW_ID}/lift`);
      liftPosts += 1;
      keys.push(new Headers(init?.headers).get("Idempotency-Key") ?? "");
      if (liftPosts === 1) throw new TypeError("committed lift response lost");
      return jsonResponse(suppressionRecord({
        status: "lifted",
        lifted_at: "2026-08-24T21:00:00Z",
        lift_reason_code: "manual_release",
      }), 201);
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "contacts.suppression.manage",
    ], ["compliance"]), fetcher);

    await screen.findByLabelText("Suppression metadata table");
    await user.click(screen.getByRole("button", { name: "Prepare lift" }));
    const liftButton = screen.getByRole("button", { name: "Lift suppression" });
    await user.click(liftButton);
    expect(await screen.findByText("Failed to lift suppression: invalid_response"))
      .toBeInTheDocument();
    await user.click(liftButton);
    await waitFor(() => expect(liftPosts).toBe(2));
    expect(keys[1]).toBe(keys[0]);
    expect(screen.getByText("Failed to lift suppression: invalid_response"))
      .toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Refresh" }));
    expect(await screen.findByText("Previous suppression lift confirmed from the list."))
      .toBeInTheDocument();
    expect(gets).toBe(2);
    expect(liftPosts).toBe(2);
    expect(screen.queryByRole("button", { name: "Lift suppression" })).not.toBeInTheDocument();
    expect(screen.getByText("lifted")).toBeInTheDocument();
    router.dispose();
  });

  it("consent lookup sonucunda alıcıyı geri göstermez ve RET için açık onay ister", async () => {
    const user = userEvent.setup();
    const phone = "+905551112233";
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname.endsWith("/lookup")) return jsonResponse({
        id: VERSION_ID, brand_id: BRAND_ID, consent_type: "MESAJ", status: "ONAY",
        consent_occurred_at: "2026-08-24T20:00:00Z", observed_at: "2026-08-24T20:01:00Z",
        cache_expires_at: "2026-08-25T20:01:00Z", source: "iys", stale: false,
      });
      expect(JSON.parse(String(init?.body))).toMatchObject({ status: "RET" });
      return jsonResponse({
        id: VERSION_ID, brand_id: BRAND_ID, status: "RET", source: "consent_api",
        occurred_at: "2026-08-24T20:00:00Z", committed_at: "2026-08-24T20:01:00Z",
        cancelled_recipient_count: 2, replayed: false,
      }, 202);
    });
    const router = renderRoute("/consents", tenantSession([
      "compliance.consent.read", "compliance.consent.manage",
    ], ["compliance"]), fetcher);
    await user.type(await screen.findByLabelText("Brand ID"), BRAND_ID);
    expect(screen.getAllByLabelText("Brand ID")).toHaveLength(1);
    await user.type(screen.getByLabelText("Recipient phone"), phone);
    await user.click(screen.getByRole("button", { name: "Check consent status" }));
    expect(await screen.findByText("PII-free consent status loaded.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Record RET" })).toBeDisabled();
    expect(screen.queryByText(phone)).not.toBeInTheDocument();
    await user.type(screen.getByLabelText("Consent event time"), "2026-08-24T23:00");
    await user.click(screen.getByLabelText(/suppression and cancel pending deliveries/));
    await user.click(screen.getByRole("button", { name: "Record RET" }));
    expect(await screen.findByText(/2 pending recipient\(s\) cancelled/)).toBeInTheDocument();
    router.dispose();
  });

  it("pending suppression manuel refresh'ini unmount sırasında abort eder", async () => {
    const user = userEvent.setup();
    let gets = 0;
    let refreshSignal: AbortSignal | undefined;
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      gets += 1;
      if (gets === 1) return jsonResponse({ items: [] });
      refreshSignal = init?.signal ?? undefined;
      return await new Promise<Response>((_resolve, reject) => {
        refreshSignal?.addEventListener("abort", () => {
          reject(new DOMException("suppression refresh aborted", "AbortError"));
        }, { once: true });
      });
    });
    const client = new ContractClient({
      baseUrl: runtimeConfig.apiBaseUrl,
      session: tenantSession([
        "compliance.consent.read", "contacts.suppression.manage",
      ], ["compliance"]),
      fetcher,
    });
    const view = render(<ConsentsWorkspace client={client} />);
    const listSection = (await screen.findByRole("heading", {
      name: "PII-free suppression records",
    })).closest("section");
    expect(listSection).not.toBeNull();
    await within(listSection!).findByText("No records");

    await user.click(within(listSection!).getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(gets).toBe(2));
    expect(refreshSignal?.aborted).toBe(false);
    view.unmount();
    expect(refreshSignal?.aborted).toBe(true);
    await act(async () => { await Promise.resolve(); });
  });

  it("client-session değişiminde eski suppression refresh'ini abort eder ve stale commit'i engeller", async () => {
    const user = userEvent.setup();
    let oldGets = 0;
    let staleSignal: AbortSignal | undefined;
    let staleFetcherReturned = false;
    let resolveStale: (response: Response) => void = () => undefined;
    const pendingStale = new Promise<Response>((resolve) => {
      resolveStale = resolve;
    });
    const oldFetcher = vi.fn<typeof fetch>(async (_input, init) => {
      oldGets += 1;
      if (oldGets === 1) return jsonResponse({ items: [] });
      staleSignal = init?.signal ?? undefined;
      const response = await pendingStale;
      staleFetcherReturned = true;
      return response;
    });
    const newFetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      items: [suppressionRecord({ reason_code: "new_session" })],
    }));
    const permissions = ["compliance.consent.read", "contacts.suppression.manage"];
    const oldClient = new ContractClient({
      baseUrl: runtimeConfig.apiBaseUrl,
      session: tenantSession(permissions, ["compliance"]),
      fetcher: oldFetcher,
    });
    const newClient = new ContractClient({
      baseUrl: runtimeConfig.apiBaseUrl,
      session: {
        ...tenantSession(permissions, ["compliance"]),
        tenantId: OTHER_TEMPLATE_ID,
      },
      fetcher: newFetcher,
    });
    const view = render(<ConsentsWorkspace client={oldClient} />);
    const listSection = (await screen.findByRole("heading", {
      name: "PII-free suppression records",
    })).closest("section");
    expect(listSection).not.toBeNull();
    await within(listSection!).findByText("No records");
    await user.click(within(listSection!).getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(oldGets).toBe(2));
    expect(staleSignal?.aborted).toBe(false);

    view.rerender(<ConsentsWorkspace client={newClient} />);
    await waitFor(() => expect(staleSignal?.aborted).toBe(true));
    expect(await screen.findByText("new_session")).toBeInTheDocument();

    await act(async () => {
      resolveStale(jsonResponse({
        items: [suppressionRecord({
          id: OTHER_TEMPLATE_ID,
          reason_code: "stale_session",
        })],
      }));
      await Promise.resolve();
      await Promise.resolve();
    });
    await waitFor(() => expect(staleFetcherReturned).toBe(true));
    expect(screen.getByText("new_session")).toBeInTheDocument();
    expect(screen.queryByText("stale_session")).not.toBeInTheDocument();
    view.unmount();
  });
});
