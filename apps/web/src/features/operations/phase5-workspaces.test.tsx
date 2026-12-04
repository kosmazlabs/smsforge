import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const PAYMENT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const WALLET_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";
const SETTLEMENT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd0";
const DIFFERENCE_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
const runtimeConfig = { environment: "test" as const, apiBaseUrl: "https://control.internal.example", supabaseUrl: "https://supabase.internal.example", supabasePublishableKey: "local-publishable-test-key" };

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function renderTenant(path: string, permissions: readonly string[], roles: readonly string[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter({ authorizedTenantSession: { tenantId: TENANT_ID, credential: "bearer", permissions, roles }, tenantFetcher: fetcher });
  render(<RuntimeConfigProvider value={runtimeConfig}><RouterProvider router={router} /></RuntimeConfigProvider>);
  return router;
}

function renderPlatform(path: string, permissions: readonly string[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter({ authorizedPlatformSession: { selectedTenantId: TENANT_ID, credential: "bearer", permissions, roles: ["platform_finance"] }, platformFetcher: fetcher });
  render(<RuntimeConfigProvider value={runtimeConfig}><RouterProvider router={router} /></RuntimeConfigProvider>);
  return router;
}

afterEach(() => { vi.restoreAllMocks(); window.history.replaceState({}, "", "/"); });

describe("Phase 5 gerçek finans ve raporlama workspaces", () => {
  it("cüzdanda bağımsız bölümleri permission-aware yükler ve partial-success gösterir", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input)); expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (url.pathname === "/v1/wallet") return jsonResponse([{ id: WALLET_ID, currency: "TRY", funded_minor: 5000, charged_minor: 1200, ledger_balance_minor: 3800, held_minor: 300, available_minor: 3500, version: 4, updated_at: "2026-08-24T20:00:00Z" }]);
      if (url.pathname === "/v1/pricing") return jsonResponse({ error: { code: "pricing_temporarily_unavailable" } }, 503);
      if (url.pathname === "/v1/tax-rules") return jsonResponse([{ id: PAYMENT_ID, tax_type: "VAT", version: 1, rate_basis_points: 2000, calculation_order: 1, compound_on_previous: false }]);
      return jsonResponse([]);
    });
    const router = renderTenant("/wallet", ["finance.wallet.read", "finance.pricing.read", "finance.taxes.read"], ["finance"], fetcher);
    expect(await screen.findByText(/Partial results/)).toBeInTheDocument();
    expect(screen.getByText(/3,500 TRY/)).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("pricing_temporarily_unavailable");
    expect(screen.getByRole("heading", { name: "Current tax rules" })).toBeInTheDocument();
    expect(screen.queryByText("Backend dependency not ready")).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(4); router.dispose();
  });

  it("ödeme tokenlarını POST sonrasında formdan siler ve belirsiz sonucu başarı saymaz", async () => {
    const user = userEvent.setup(); let postedBody: Record<string, unknown> | undefined;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (init?.method === "POST") { postedBody = JSON.parse(String(init.body)) as Record<string, unknown>; return jsonResponse({ payment_id: PAYMENT_ID, status: "unknown", reconciliation_required: true }, 202); }
      expect(url.pathname).toBe("/v1/payments"); return jsonResponse({ items: [] });
    });
    const router = renderTenant("/payments", ["finance.payments.read", "finance.payments.manage"], ["finance"], fetcher);
    await screen.findByRole("heading", { name: "Token-free payments" });
    await user.type(screen.getByLabelText("Amount (minor units)"), "12550");
    await user.type(screen.getByLabelText("One-time PSP token"), "opaque-payment-token-0001");
    await user.type(screen.getByLabelText("Server return target token"), "opaque-return-target-0001");
    await user.type(screen.getByLabelText("Order reference"), "order-42");
    await user.click(screen.getByRole("button", { name: "Start secure payment" }));
    expect(await screen.findByText(/queued for reconciliation/)).toBeInTheDocument();
    expect(screen.getByLabelText("One-time PSP token")).toHaveValue("");
    expect(screen.getByLabelText("Server return target token")).toHaveValue("");
    expect(postedBody).not.toHaveProperty("tenant_id"); expect(postedBody).toMatchObject({ order_reference: "order-42", amount_minor: 12550 });
    router.dispose();
  });

  it("PostgreSQL raporunu ve async export kuyruğunu ayrı erişilebilir durumlarla çalıştırır", async () => {
    const user = userEvent.setup(); let reportCalls = 0; const exportQueries: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      if (url.pathname.startsWith("/v1/reports/")) { reportCalls += 1; return jsonResponse({ report_code: "cost", from: url.searchParams.get("from"), until: url.searchParams.get("until"), source_of_truth: "postgresql", rows: [{ currency: "TRY", amount_minor: 12550 }] }); }
      if (url.pathname === "/v1/exports" && init?.method === "POST") return jsonResponse({ id: PAYMENT_ID, report_code: "cost", format: "csv", status: "pending", requested_at: "2026-08-24T20:00:00Z" }, 202);
      if (url.pathname === "/v1/exports") { exportQueries.push(url.search); return jsonResponse({ items: [] }); }
      return jsonResponse({ id: PAYMENT_ID, report_code: "cost", format: "csv", status: "running", requested_at: "2026-08-24T20:00:00Z" });
    });
    const router = renderTenant("/reports/cost?export_status=pending", ["reports.read", "reports.export"], ["reporter"], fetcher);
    expect(await screen.findByText("12550")).toBeInTheDocument(); expect(screen.getByText("TRY")).toBeInTheDocument();
    await waitFor(() => expect(exportQueries).toContain("?limit=50&status=pending&report_code=cost"));
    expect(screen.getByLabelText("Status")).toHaveValue("pending");
    await user.clear(screen.getByLabelText("From"));
    expect(screen.getByLabelText("From")).toHaveValue(""); expect(reportCalls).toBe(1);
    await user.click(screen.getByRole("button", { name: "Start export" }));
    expect(await screen.findByText(/Export queued: pending/)).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "pending" })).toBeInTheDocument();
    expect(screen.getByText(/never produces raw keys or permanent URLs/)).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Export jobs" })).toHaveAttribute("aria-busy", "false");
    router.dispose();
  });

  it("teslimat rotasında latency alt raporunu aynı bounded canlı workspace ile çalıştırır", async () => {
    const paths: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input)); paths.push(`${url.pathname}${url.search}`);
      if (url.pathname.startsWith("/v1/reports/")) { const code = url.pathname.split("/").at(-1); return jsonResponse({ report_code: code, from: url.searchParams.get("from"), until: url.searchParams.get("until"), source_of_truth: "postgresql", rows: [] }); }
      return jsonResponse({ items: [] });
    });
    const router = renderTenant("/reports/delivery?report_code=latency", ["reports.read", "reports.export"], ["reporter"], fetcher);
    expect(await screen.findByRole("heading", { name: "latency report" })).toBeInTheDocument();
    await waitFor(() => expect(paths.some((path) => path.startsWith("/v1/reports/latency?"))).toBe(true));
    router.dispose();
  });

  it("export permission yokken bölümü ARIA uyarısıyla kapatır ve export API'sine gitmez", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/v1/reports/compliance");
      return jsonResponse({ report_code: "compliance", from: url.searchParams.get("from"), until: url.searchParams.get("until"), source_of_truth: "postgresql", rows: [] });
    });
    const router = renderTenant("/reports/compliance", ["reports.read"], ["reporter"], fetcher);
    expect(await screen.findByRole("heading", { name: "compliance report" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Access denied");
    const exportButton = screen.getByRole("button", { name: "Start export" });
    expect(exportButton).toBeDisabled();
    fireEvent.submit(exportButton.closest("form")!);
    expect(await screen.findByText(/Export is disabled without reports\.export permission and valid CSRF protection/)).toBeInTheDocument();
    expect(screen.getByLabelText("From")).toBeRequired();
    expect(fetcher).toHaveBeenCalledTimes(1); router.dispose();
  });

  it("platform mutabakat farkında onay kutusu olmadan kararı kapatır ve tenant'ı body'ye koymaz", async () => {
    const user = userEvent.setup(); const mutationBodies: Record<string, unknown>[] = [];
    const settlement = { id: SETTLEMENT_ID, provider_code: "provider_a", period_start: "2026-08-01T00:00:00Z", period_end: "2026-08-24T00:00:00Z", status: "requires_review", expected_minor: 1000, reported_minor: 900, currency: "TRY", difference_count: 1, started_at: "2026-08-24T20:00:00Z" };
    const difference = { id: DIFFERENCE_ID, difference_type: "amount", expected_minor: 1000, actual_minor: 900, delta_minor: -100, currency: "TRY", status: "manual_review", created_at: "2026-08-24T20:01:00Z" };
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input)); expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method === "POST") { mutationBodies.push(JSON.parse(String(init.body)) as Record<string, unknown>); return jsonResponse({ id: DIFFERENCE_ID, status: "accepted", resolution_reference: "ticket-42", resolution_reason: "Bağımsız delil kontrolü", resolved_at: "2026-08-24T20:02:00Z", replayed: false }); }
      if (url.pathname === "/v1/admin/settlements") return jsonResponse({ items: [settlement] });
      return jsonResponse({ ...settlement, differences: [difference] });
    });
    const router = renderPlatform("/ops/settlements", ["finance.reconciliation.read", "finance.reconciliation.manage"], fetcher);
    await user.click(await screen.findByRole("button", { name: "Review differences" }));
    await user.click(await screen.findByRole("button", { name: "Decide" }));
    const decisionButton = screen.getByRole("button", { name: "Apply decision with step-up" }); expect(decisionButton).toBeDisabled();
    await user.type(screen.getByLabelText("Resolution reference"), "ticket-42"); await user.type(screen.getByLabelText("Description"), "Bağımsız delil kontrolü");
    await user.click(screen.getByLabelText(/not the actor who opened this settlement/)); expect(decisionButton).toBeEnabled(); await user.click(decisionButton);
    await waitFor(() => expect(mutationBodies).toHaveLength(1)); expect(mutationBodies[0]).toEqual({ decision: "accepted", resolution_reference: "ticket-42", resolution_reason: "Bağımsız delil kontrolü" }); expect(mutationBodies[0]).not.toHaveProperty("tenant_id");
    expect(await screen.findByText(/closed as accepted/)).toBeInTheDocument(); router.dispose();
  });
});
