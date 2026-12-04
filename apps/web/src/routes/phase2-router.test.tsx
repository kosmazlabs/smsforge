import { render, screen, waitFor } from "@testing-library/react";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../config/runtime-config-context";
import { createAppRouter, RouteLoadingFallback } from "./router";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const permissions = [
  "onboarding.read",
  "onboarding.manage",
  "contacts.read",
  "contacts.manage",
  "contacts.import",
  "compliance.header.read",
  "compliance.header.manage",
  "compliance.domain.read",
  "compliance.domain.manage",
];
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

function jsonResponse(value: unknown): Response {
  return new Response(JSON.stringify(value), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function refreshResponse(): Response {
  return jsonResponse({
    csrf_token: "r".repeat(43),
    expires_at: new Date(Date.now() + 60 * 60 * 1_000).toISOString(),
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

describe("Phase2 router integration", () => {
  it("route chunk yüklenirken erişilebilir ve canlı bir durum sunar", () => {
    render(<RouteLoadingFallback />);

    expect(screen.getByRole("status")).toHaveAttribute("aria-live", "polite");
    expect(screen.getByRole("status")).toHaveAttribute("aria-busy", "true");
    expect(screen.getByRole("status")).toHaveTextContent("Loading page...");
  });

  it.each([
    ["/onboarding", "Onboarding & application"],
    ["/contacts", "Contacts"],
    ["/lists", "Lists & tags"],
    ["/imports", "Contact imports"],
    ["/headers", "Sender IDs"],
    ["/settings/domains", "Domain verification"],
  ])("mounts the real owned screen at %s", async (path, heading) => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const url = String(input);
      if (url.endsWith("/v1/auth/session/refresh")) {
        return refreshResponse();
      }
      if (url.endsWith("/v1/memberships")) {
        return jsonResponse({ memberships: [{ tenant_id: TENANT_ID, permissions }] });
      }
      if (url.endsWith("/v1/me")) {
        return jsonResponse({
          tenant_id: TENANT_ID,
          credential: "bearer",
          membership: { permissions },
        });
      }
      return jsonResponse({ items: [] });
    });
    vi.stubGlobal("fetch", fetcher);
    window.history.replaceState({}, "", path);
    const router = createAppRouter();

    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <RouterProvider router={router} />
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByRole("heading", { name: heading })).toBeInTheDocument();
    await waitFor(() => expect(fetcher).toHaveBeenCalled());
    expect(screen.queryByText("Bu modül uygulama planında tanımlıdır.")).not.toBeInTheDocument();
    router.dispose();
  });

  it("uses the auth-shell session and fetcher without reading browser credentials", async () => {
    const tenantFetcher = vi.fn<typeof fetch>(async (input) => {
      expect(String(input)).toBe("https://control.internal.example/v1/contacts");
      return jsonResponse({ items: [] });
    });
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(() => {
      throw new Error("global fetch must not own an authenticated Phase2 session");
    }));
    window.history.replaceState({}, "", "/contacts");
    const router = createAppRouter({
      authorizedTenantSession: {
        tenantId: TENANT_ID,
        credential: "bff_session",
        csrfToken: "csrf-reveal-once-token",
        permissions,
      },
      tenantFetcher,
    });

    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <RouterProvider router={router} />
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByText("No contacts yet.")).toBeInTheDocument();
    expect(tenantFetcher).toHaveBeenCalledTimes(1);
    router.dispose();
  });
});
