import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { OnboardingPage } from "./OnboardingPage";
import {
  AuthorizedTenantProvider,
  useTenantSessionState,
} from "./tenant-session-context";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const OTHER_TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

function StateProbe() {
  const { state } = useTenantSessionState();
  return <p>{state.status === "error" ? state.code : state.status}</p>;
}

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

describe("AuthorizedTenantProvider", () => {
  it("fails closed instead of choosing among multiple tenant memberships", async () => {
    const fetcher: typeof fetch = async (input) => String(input).endsWith("/v1/auth/session/refresh")
      ? refreshResponse()
      : jsonResponse({
          memberships: [
            { tenant_id: TENANT_ID, permissions: ["contacts.read"] },
            { tenant_id: OTHER_TENANT_ID, permissions: ["contacts.read"] },
          ],
        });
    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <AuthorizedTenantProvider fetcher={fetcher}>
          <StateProbe />
        </AuthorizedTenantProvider>
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByText("tenant_selection_required")).toBeInTheDocument();
  });

  it("copies the server-selected tenant into the identity verification header", async () => {
    const requests: { readonly url: string; readonly tenant: string | null }[] = [];
    const fetcher: typeof fetch = async (input, init) => {
      const url = String(input);
      requests.push({ url, tenant: new Headers(init?.headers).get("X-Tenant-ID") });
      if (url.endsWith("/v1/auth/session/refresh")) {
        return refreshResponse();
      }
      if (url.endsWith("/v1/memberships")) {
        return jsonResponse({
          memberships: [{ tenant_id: TENANT_ID, permissions: ["contacts.read"] }],
        });
      }
      return jsonResponse({
        tenant_id: TENANT_ID,
        credential: "bearer",
        membership: { permissions: ["contacts.read"] },
      });
    };
    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <AuthorizedTenantProvider fetcher={fetcher}>
          <StateProbe />
        </AuthorizedTenantProvider>
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByText("ready")).toBeInTheDocument();
    expect(requests).toEqual([
      { url: "https://control.internal.example/v1/auth/session/refresh", tenant: null },
      { url: "https://control.internal.example/v1/memberships", tenant: null },
      { url: "https://control.internal.example/v1/me", tenant: TENANT_ID },
    ]);
  });

  it("renders a permission state and does not trust route visibility as authorization", () => {
    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <AuthorizedTenantProvider initialSession={{
          tenantId: TENANT_ID,
          credential: "bearer",
          permissions: ["contacts.read"],
        }}>
          <OnboardingPage />
        </AuthorizedTenantProvider>
      </RuntimeConfigProvider>,
    );

    expect(
      screen.getByRole("heading", { name: "You do not have permission to access this screen" }),
    ).toBeInTheDocument();
    expect(screen.getByText("Required permission: onboarding.read")).toBeInTheDocument();
  });

  it("rejects malformed role claims from the identity response", async () => {
    const fetcher: typeof fetch = async (input) => {
      if (String(input).endsWith("/v1/auth/session/refresh")) {
        return refreshResponse();
      }
      if (String(input).endsWith("/v1/memberships")) {
        return jsonResponse({
          memberships: [{ tenant_id: TENANT_ID, permissions: ["messages.read"] }],
        });
      }
      return jsonResponse({
        tenant_id: TENANT_ID,
        credential: "bearer",
        membership: {
          permissions: ["messages.read"],
          roles: ["reporter", "<script>platform_owner</script>"],
        },
      });
    };
    render(
      <RuntimeConfigProvider value={runtimeConfig}>
        <AuthorizedTenantProvider fetcher={fetcher}>
          <StateProbe />
        </AuthorizedTenantProvider>
      </RuntimeConfigProvider>,
    );

    expect(await screen.findByText("invalid_identity_response")).toBeInTheDocument();
  });
});
