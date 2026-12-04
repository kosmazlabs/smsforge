import { act, render, screen, within } from "@testing-library/react";
import { MemoryRouter, RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";
import { PlatformOpsWorkspace } from "./PlatformOpsWorkspaces";
import {
  ContractApiError,
  ContractClient,
  type PlatformOverviewItem,
} from "./contract-client";

const DEPLOYMENT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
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

function overviewItem(
  overrides: Readonly<Record<string, unknown>> = {},
): PlatformOverviewItem {
  return {
    id: DEPLOYMENT_ID,
    title: "SMS Platform",
    status: "active",
    summary: "Deployment, kuyruk ve olay özetleri",
    occurred_at: "2026-08-24T20:00:00Z",
    facts: {
      tenant_count: 7,
      pending_tenant_count: 2,
      queue_pending_count: 11,
      dlq_unreplayed_count: 3,
      open_incident_count: 5,
    },
    ...overrides,
  } as PlatformOverviewItem;
}

function overviewPage(
  items: readonly unknown[] = [overviewItem()],
): Readonly<Record<string, unknown>> {
  return { resource: "overview", items };
}

function overviewClient(fetcher: typeof fetch): ContractClient {
  return new ContractClient({
    baseUrl: "https://control.internal.example",
    session: {
      credential: "bearer",
      permissions: ["platform.overview.read"],
      roles: ["platform_operator"],
    },
    fetcher,
  });
}

const routers: Array<ReturnType<typeof createAppRouter>> = [];

function renderOverview(fetcher: typeof fetch) {
  window.history.replaceState({}, "", "/ops/overview");
  const router = createAppRouter({
    authorizedPlatformSession: {
      credential: "bearer",
      permissions: ["platform.overview.read"],
      roles: ["platform_operator"],
    },
    platformFetcher: fetcher,
  });
  routers.push(router);
  render(
    <RuntimeConfigProvider value={runtimeConfig}>
      <RouterProvider router={router} />
    </RuntimeConfigProvider>,
  );
}

afterEach(() => {
  for (const router of routers.splice(0)) router.dispose();
  vi.restoreAllMocks();
  window.history.replaceState({}, "", "/");
});

describe("Platform overview contract", () => {
  it("exact GET semantiğiyle tenant, CSRF, idempotency ve body header'ı üretmez", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      const headers = new Headers(init?.headers);
      expect(url.pathname).toBe("/v1/admin/ops/overview");
      expect(url.search).toBe("?limit=1");
      expect(init?.method).toBe("GET");
      expect(init?.body).toBeUndefined();
      expect(init?.cache).toBe("no-store");
      expect(init?.credentials).toBe("include");
      expect(init?.redirect).toBe("error");
      expect(headers.get("Accept")).toBe("application/json");
      expect(headers.get("Content-Type")).toBeNull();
      expect(headers.get("X-Tenant-ID")).toBeNull();
      expect(headers.get("X-CSRF-Token")).toBeNull();
      expect(headers.get("Idempotency-Key")).toBeNull();
      return jsonResponse(overviewPage());
    });
    const client = new ContractClient({
      baseUrl: "https://control.internal.example",
      session: {
        credential: "bff_session",
        csrfToken: "csrf-token-from-platform-shell",
        selectedTenantId: TENANT_ID,
        permissions: ["platform.overview.read"],
        roles: ["platform_operator"],
      },
      fetcher,
      newIdempotencyKey: () => "must-not-be-used-000001",
    });

    await expect(client.getPlatformOverview()).resolves.toEqual(overviewPage());
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["yanlış resource", { resource: "queues", items: [overviewItem()] }],
    ["tenant-bound item", overviewPage([{ ...overviewItem(), tenant_id: TENANT_ID }])],
    ["eksik fact", overviewPage([overviewItem({
      facts: {
        pending_tenant_count: 2,
        queue_pending_count: 11,
        dlq_unreplayed_count: 3,
        open_incident_count: 5,
      },
    })])],
    ["fazladan fact", overviewPage([overviewItem({
      facts: { ...overviewItem().facts, provider_health: "healthy" },
    })])],
    ["negatif sayaç", overviewPage([overviewItem({
      facts: { ...overviewItem().facts, queue_pending_count: -1 },
    })])],
    ["kesirli sayaç", overviewPage([overviewItem({
      facts: { ...overviewItem().facts, dlq_unreplayed_count: 1.5 },
    })])],
    ["pending toplamdan büyük", overviewPage([overviewItem({
      facts: { ...overviewItem().facts, tenant_count: 1, pending_tenant_count: 2 },
    })])],
    ["birden fazla deployment", overviewPage([overviewItem(), overviewItem()])],
    ["overview cursor", { ...overviewPage(), next_cursor: "a".repeat(65) }],
  ])("%s ihlalini fail-closed reddeder", async (_name, payload) => {
    const client = overviewClient(
      vi.fn<typeof fetch>(async () => jsonResponse(payload)),
    );
    await expect(client.getPlatformOverview()).rejects.toBeInstanceOf(ContractApiError);
  });

  it("boş exact overview sayfasını sıfır sayaç üretmeden korur", async () => {
    const client = overviewClient(
      vi.fn<typeof fetch>(async () => jsonResponse(overviewPage([]))),
    );
    await expect(client.getPlatformOverview()).resolves.toEqual(overviewPage([]));
  });
});

describe("Platform overview workspace", () => {
  it("yükleme durumunu adlandırılmış region içinde erişilebilir gösterir", async () => {
    const fetcher = vi.fn<typeof fetch>(() => new Promise<Response>(() => undefined));
    renderOverview(fetcher);

    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    expect(region).toHaveAttribute("aria-busy", "true");
    expect(within(region).getByText("Loading")).toBeInTheDocument();
  });

  it("aborted eski okumanın geç success sonucuyla yeni state'i ezmesini engeller", async () => {
    let resolveFirst: ((value: Response) => void) | undefined;
    let firstSignal: AbortSignal | null | undefined;
    const firstFetcher = vi.fn<typeof fetch>((_input, init) => {
      firstSignal = init?.signal;
      return new Promise<Response>((resolve) => {
        resolveFirst = resolve;
      });
    });
    const secondItem = overviewItem({
      facts: {
        ...overviewItem().facts,
        tenant_count: 19,
        pending_tenant_count: 4,
      },
    });
    const secondFetcher = vi.fn<typeof fetch>(
      async () => jsonResponse(overviewPage([secondItem])),
    );
    const view = render(
      <MemoryRouter>
        <PlatformOpsWorkspace client={overviewClient(firstFetcher)} routeId="ops-overview" />
      </MemoryRouter>,
    );
    expect(await screen.findByText("Loading")).toBeInTheDocument();

    view.rerender(
      <MemoryRouter>
        <PlatformOpsWorkspace client={overviewClient(secondFetcher)} routeId="ops-overview" />
      </MemoryRouter>,
    );
    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    expect(await within(region).findByText("Total tenants")).toHaveTextContent("Total tenants");
    expect(within(region).getByText("Total tenants").parentElement).toHaveTextContent("19");
    expect(firstSignal?.aborted).toBe(true);

    await act(async () => {
      resolveFirst?.(jsonResponse(overviewPage()));
      await Promise.resolve();
    });
    expect(within(region).getByText("Total tenants").parentElement).toHaveTextContent("19");
    expect(within(region).getByText("Total tenants").parentElement).not.toHaveTextContent("7");
  });

  it("strict sayaçları semantic kartlarla ve gerçek anlam sınırlarıyla gösterir", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(overviewPage()));
    renderOverview(fetcher);

    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    expect(await within(region).findByLabelText("Deployment status: active")).toBeInTheDocument();
    const terms = Array.from(region.querySelectorAll("dt")).map((node) => node.textContent);
    const definitions = Array.from(region.querySelectorAll("dd")).map((node) => node.textContent);
    expect(terms).toEqual([
      "Total tenants",
      "Pending or under-review tenants",
      "Unpublished transactional outbox records",
      "Unreplayed dead-letter records",
      "Recorded incident.opened events",
      "Projection timestamp",
    ]);
    expect(definitions.slice(0, 5)).toEqual(["7", "2", "11", "3", "5"]);
    expect(region).toHaveTextContent("The outbox count is not broker queue depth or lag.");
    expect(region).toHaveTextContent("The incident.opened count is also not the number of currently open incidents.");
    expect(within(region).queryByRole("table")).not.toBeInTheDocument();
  });

  it("boş projection için sayaç uydurmadan empty durumu gösterir", async () => {
    renderOverview(vi.fn<typeof fetch>(async () => jsonResponse(overviewPage([]))));

    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    expect(await within(region).findByText("No records found")).toBeInTheDocument();
    expect(within(region).getByText(/missing counters are not assumed to be zero/)).toBeInTheDocument();
    expect(region.querySelector("dl")).toBeNull();
  });

  it("backend hatasını serbest hata metni sızdırmadan error durumuna taşır", async () => {
    renderOverview(vi.fn<typeof fetch>(async () => jsonResponse({
      error: {
        code: "overview_store_unavailable",
        message: "secret +905551112233",
        request_id: DEPLOYMENT_ID,
        retryable: true,
      },
    }, 503)));

    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("overview_store_unavailable");
    expect(alert).not.toHaveTextContent("+905551112233");
  });

  it("sunucu 403 sonucunu permission alert olarak gösterir", async () => {
    renderOverview(vi.fn<typeof fetch>(async () => jsonResponse({
      error: {
        code: "permission_denied",
        message: "internal authorization detail",
        request_id: DEPLOYMENT_ID,
        retryable: false,
      },
    }, 403)));

    const region = await screen.findByRole("region", { name: "Deployment operations overview" });
    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("platform.overview.read");
    expect(alert).not.toHaveTextContent("internal authorization detail");
  });
});
