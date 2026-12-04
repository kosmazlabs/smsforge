import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const ACCOUNT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const KEY_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
}

function renderDeveloper(path: string, permissions: readonly string[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter({
    authorizedTenantSession: {
      tenantId: TENANT_ID, credential: "bearer", permissions, roles: ["developer"],
    },
    tenantFetcher: fetcher,
  });
  render(<RuntimeConfigProvider value={runtimeConfig}><RouterProvider router={router} /></RuntimeConfigProvider>);
  return router;
}

afterEach(() => { vi.restoreAllMocks(); window.history.replaceState({}, "", "/"); });

describe("Developer Center gerçek çalışma alanları", () => {
  it("API anahtarını dar scope ve tenant dışı body ile üretip secret'ı yalnız create görünümünde gösterir", async () => {
    const user = userEvent.setup();
    const posts: { readonly headers: Headers; readonly body: Record<string, unknown> }[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBe(TENANT_ID);
      if (init?.method === "POST") {
        posts.push({ headers: new Headers(init.headers), body: JSON.parse(String(init.body)) as Record<string, unknown> });
        return jsonResponse({
          id: KEY_ID, visible_prefix: "sk_test_visible", secret: `sk_test_visible_${"a".repeat(44)}`,
          scopes: ["tenant.read", "message.read"], expires_at: "2026-09-20T12:00:00Z",
        }, 201);
      }
      if (url.pathname === "/v1/developer/catalog") return jsonResponse({
        service_accounts: [{ id: ACCOUNT_ID, name: "local-sender", status: "active" }],
        brands: [], sender_headers: [],
      });
      return jsonResponse({ items: [] });
    });
    const router = renderDeveloper("/developers/api-keys", [
      "iam.api_key.read", "iam.api_key.manage", "iam.service_account.read",
    ], fetcher);

    await screen.findByRole("option", { name: "local-sender" });
    await user.selectOptions(screen.getByLabelText("Service account"), ACCOUNT_ID);
    await user.click(screen.getByRole("button", { name: "Create key with step-up" }));
    expect(await screen.findByRole("heading", { name: "One-time API key" })).toBeInTheDocument();
    const revealedSecret = screen.getByText(/^sk_test_visible_/);
    expect(revealedSecret.closest("output")).toHaveAccessibleName("One-time API key");
    expect(posts).toHaveLength(1);
    expect(posts[0]?.headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
    expect(posts[0]?.body).toMatchObject({
      service_account_id: ACCOUNT_ID,
      scopes: ["tenant.read", "message.read"],
      ip_allowlist: ["127.0.0.1/32"],
    });
    expect(posts[0]?.body).not.toHaveProperty("tenant_id");
    await user.click(screen.getByRole("button", { name: "Clear from screen" }));
    expect(screen.queryByText(/^sk_test_visible_/)).not.toBeInTheDocument();
    router.dispose();
  });

  it("webhook metadata okumasını manage permission olmadan açar ama mutasyonu erişilebilir biçimde kapatır", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({ items: [] }));
    const router = renderDeveloper("/developers/webhooks", ["messaging.webhook.read"], fetcher);
    expect(await screen.findByRole("heading", { name: "Webhook endpoints and delivery summary" })).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("Access denied");
    expect(screen.getByText("No records found for this company.")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("sandbox preview isteğini gerçek endpoint'e gönderir ve başarıyı server sonucundan üretir", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://control.internal.example/v1/messages/preview");
      expect((JSON.parse(String(init?.body)) as Record<string, unknown>)).not.toHaveProperty("tenant_id");
      return jsonResponse({
        policy_version: "sandbox-v1", quote_expires_at: "2026-08-24T20:00:00Z",
        accepted_count: 1, rejected_count: 0,
        estimated_total: { amount: "0.24", currency: "TRY" },
        items: [{ index: 0, masked_msisdn: "+90******2233", eligible: true }],
      });
    });
    const router = renderDeveloper("/developers/sandbox", ["message.send"], fetcher);
    await user.type(await screen.findByLabelText("Brand UUID"), ACCOUNT_ID);
    await user.type(screen.getByLabelText("Approved sender ID UUID"), KEY_ID);
    await user.type(screen.getByLabelText("Test recipient (E.164)"), "+905551112233");
    await user.type(screen.getByLabelText("Message text"), "Sandbox denemesi");
    await user.click(screen.getByRole("button", { name: "Preview on server" }));
    expect(await screen.findByRole("heading", { name: "Canonical preview result" })).toBeInTheDocument();
    expect(screen.getByText("0.24 TRY")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("doküman rotası canonical release artifact bağlantılarını API çağrısı yapmadan sunar", async () => {
    const fetcher = vi.fn<typeof fetch>();
    const router = renderDeveloper("/developers/docs", ["tenant.read"], fetcher);
    expect(await screen.findByRole("heading", { name: "Machine-readable contracts" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open REST OpenAPI 3.1 contract" })).toHaveAttribute("href", "/contracts/openapi/public-v1.yaml");
    expect(screen.getByRole("link", { name: "Open Events AsyncAPI contract" })).toHaveAttribute("href", "/contracts/asyncapi/platform-events-v1.yaml");
    await waitFor(() => expect(fetcher).not.toHaveBeenCalled());
    router.dispose();
  });
});
