import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, RouterProvider, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { AppShell } from "../../components/AppShell";
import { getRouteById } from "../../routes/manifest";
import { createAppRouter } from "../../routes/router";
import { DataStatePanel, hasModuleAccess, RouteModulePage } from "./RouteModulePage";
import { operationalModules } from "./module-catalog";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const BRAND_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const HEADER_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcf";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function renderRouter(path: string, options: Parameters<typeof createAppRouter>[0]) {
  window.history.replaceState({}, "", path);
  const router = createAppRouter(options);
  render(
    <RuntimeConfigProvider value={runtimeConfig}>
      <RouterProvider router={router} />
    </RuntimeConfigProvider>,
  );
  return router;
}

function LocationProbe() {
  const location = useLocation();
  return <output aria-label="Etkin URL filtresi">{location.search}</output>;
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

describe("Faz 6 route-aware modüller", () => {
  it("52 ortak operasyon rotasını exhaustive ve route-specific kataloglar", () => {
    expect(Object.keys(operationalModules)).toHaveLength(52);
    for (const [routeId, definition] of Object.entries(operationalModules)) {
      expect(definition.description.length, routeId).toBeGreaterThan(24);
      expect(definition.capabilities.length, routeId).toBeGreaterThanOrEqual(3);
      expect(definition.backendDependency, routeId).toMatch(/OpenAPI|contract|endpoint|deployment/iu);
    }
  });

  it("mesaj read modelini canlı yükler ve kapalı state filtresini URL ile uygular", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      expect(url.pathname).toBe("/v1/messages");
      return jsonResponse({
        items: [{
          id: "018f4c2a-1b2c-7d8e-9f01-23456789abd6",
          message_class: "transactional",
          state: url.searchParams.get("state") ?? "ACCEPTED",
          state_version: 2,
          segments: 1,
          quote: { amount_minor: "12", currency: "TRY" },
          accepted_at: "2026-08-24T20:00:00Z",
          updated_at: "2026-08-24T20:01:00Z",
        }],
      });
    });
    const session = {
      tenantId: TENANT_ID,
      credential: "bearer" as const,
      permissions: ["messages.read"],
      roles: ["reporter"],
    };
    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <MemoryRouter initialEntries={["/messages"]}>
          <AppShell authorizedTenantSession={session} tenantFetcher={fetcher}>
            <RouteModulePage route={getRouteById("messages")} />
          </AppShell>
          <LocationProbe />
        </MemoryRouter>
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByRole("heading", { level: 1, name: "Messages" })).toBeInTheDocument();
    expect(screen.getByText(/This screen displays live data read-only/)).toBeInTheDocument();
    expect((await screen.findAllByText("ACCEPTED")).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("12 TRY")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Message state"), "DELIVERED");
    await user.click(screen.getByRole("button", { name: "Apply filters" }));
    await waitFor(() => expect(screen.getByLabelText("Etkin URL filtresi")).toHaveTextContent("state=DELIVERED"));
    await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
    expect((await screen.findAllByText("DELIVERED")).length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByText("Backend dependency not ready")).not.toBeInTheDocument();
  });

  it("mesaj ayrıntısı ve canonical olayları iki bounded read çağrısından oluşturur", async () => {
    const messageID = "018f4c2a-1b2c-7d8e-9f01-23456789abd6";
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(String(input));
      if (url.pathname.endsWith("/events")) {
        return jsonResponse({ items: [{
          id: "018f4c2a-1b2c-7d8e-9f01-23456789abd7",
          message_id: messageID,
          from_state: "ACCEPTED",
          to_state: "DELIVERED",
          state_version: 2,
          occurred_at: "2026-08-24T20:01:00Z",
        }] });
      }
      return jsonResponse({
        id: messageID,
        message_class: "transactional",
        state: "DELIVERED",
        state_version: 2,
        segments: 1,
        accepted_at: "2026-08-24T20:00:00Z",
        updated_at: "2026-08-24T20:01:00Z",
      });
    });
    const router = renderRouter(`/messages/${messageID}`, {
      authorizedTenantSession: {
        tenantId: TENANT_ID, credential: "bearer",
        permissions: ["messages.read"], roles: ["reporter"],
      },
      tenantFetcher: fetcher,
    });
    expect(await screen.findByRole("heading", { name: "Message summary" })).toBeInTheDocument();
    expect(screen.getByText("ACCEPTED → DELIVERED")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("platform rotasını tenant bootstrap yapmadan canlı PII-siz detail ile açar", async () => {
    const platformFetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(new URL(String(input)).pathname).toBe(`/v1/admin/ops/tenants/${TENANT_ID}`);
      expect(new Headers(init?.headers).get("X-Tenant-ID")).toBeNull();
      return jsonResponse({
        id: TENANT_ID,
        tenant_id: TENANT_ID,
        title: "Demo Firma",
        status: "active",
        summary: "demo / standard",
        occurred_at: "2026-08-24T20:00:00Z",
        facts: { risk_score: 2, jurisdiction: "TR" },
      });
    });
    const globalFetcher = vi.fn<typeof fetch>(() => {
      throw new Error("platform route must not load tenant membership");
    });
    vi.stubGlobal("fetch", globalFetcher);
    const router = renderRouter(`/ops/tenants/${TENANT_ID}`, {
      authorizedPlatformSession: {
        selectedTenantId: TENANT_ID,
        credential: "bearer",
        permissions: ["platform.tenants.read"],
        roles: ["platform_admin"],
      },
      platformFetcher,
    });

    expect(await screen.findByRole("heading", { level: 1, name: "Tenant detail" })).toBeInTheDocument();
    expect(await screen.findByText("Demo Firma")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /impersonation/i })).not.toBeInTheDocument();
    expect(globalFetcher).not.toHaveBeenCalled();
    expect(platformFetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("hızlı gönderimi gerçek preview API'sine bağlar ve server gate yokken gönderimi kapatır", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      expect(String(input)).toBe("https://control.internal.example/v1/messages/preview");
      return jsonResponse({
        policy_version: "2026-08",
        quote_expires_at: "2026-08-24T20:00:00Z",
        accepted_count: 1,
        rejected_count: 1,
        estimated_total: { amount: "0.24", currency: "TRY" },
        items: [
          { index: 0, masked_msisdn: "+90******2233", eligible: true, encoding: "gsm7_tr_nli", segments: 1 },
          { index: 1, masked_msisdn: "+90******4455", eligible: false, encoding: "gsm7", segments: 1, rejection: { code: "consent_denied" } },
        ],
      });
    });
    const router = renderRouter("/send/quick", {
      authorizedTenantSession: {
        tenantId: TENANT_ID,
        credential: "bearer",
        permissions: ["messages.preview", "messages.send"],
        roles: ["sender"],
      },
      tenantFetcher: fetcher,
    });

    await user.type(await screen.findByLabelText("Brand ID"), BRAND_ID);
    await user.type(screen.getByLabelText("Approved sender ID"), HEADER_ID);
    await user.type(screen.getByLabelText("Message text"), "Merhaba");
    await user.type(screen.getByLabelText(/Recipients/), "+905551112233\n+905551334455");
    await user.click(screen.getByRole("button", { name: "Preview on server" }));

    expect(await screen.findByRole("heading", { name: "Current preview" })).toBeInTheDocument();
    expect(screen.getByRole("status", { name: "" })).toHaveTextContent("Partial result");
    expect(screen.getByText("+90******2233")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Confirm send" })).toBeDisabled();
    expect(fetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });

  it("rol ve permission birlikte sağlanmadan modül erişimi vermez", () => {
    const route = getRouteById("wallet");
    const definition = operationalModules.wallet;
    expect(hasModuleAccess(route, definition, {
      roles: ["finance"], permissions: ["finance.wallet.read"],
    })).toBe(true);
    expect(hasModuleAccess(route, definition, {
      roles: ["campaign_manager"], permissions: ["finance.wallet.read"],
    })).toBe(false);
    expect(hasModuleAccess(route, definition, {
      roles: ["finance"], permissions: ["messages.read"],
    })).toBe(false);
  });

  it("kritik veri durumlarını renk dışında metin ve ARIA semantiğiyle sunar", () => {
    const { rerender } = render(<DataStatePanel state="loading" />);
    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");
    rerender(<DataStatePanel state="empty" />);
    expect(screen.getByRole("status")).toHaveTextContent("No records");
    rerender(<DataStatePanel state="error" />);
    expect(screen.getByRole("alert")).toHaveTextContent("Unable to load data");
    rerender(<DataStatePanel state="permission" />);
    expect(screen.getByRole("alert")).toHaveTextContent("Access denied");
    rerender(<DataStatePanel state="partial" />);
    expect(screen.getByRole("status")).toHaveTextContent("Partial result");
  });
});
