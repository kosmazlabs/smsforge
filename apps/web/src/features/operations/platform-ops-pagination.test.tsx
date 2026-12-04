import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ContractClient } from "./contract-client";
import { PlatformOpsWorkspace } from "./PlatformOpsWorkspaces";

const BASE_URL = "https://control.internal.example";
const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const ITEM_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abce";
const CURSOR_A = "v1." + "a".repeat(32) + "_segment-" + "b".repeat(32);
const CURSOR_B = "v1." + "c".repeat(32) + "_segment-" + "d".repeat(32);

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function opsItem(title = "Kuyruk kaydı") {
  return {
    id: ITEM_ID,
    tenant_id: TENANT_ID,
    title,
    status: "pending",
    summary: "Transactional outbox metadata kaydı",
    occurred_at: "2026-08-24T20:00:00Z",
    facts: { pending_count: 2, oldest_age_seconds: 17 },
  };
}

function opsPage(
  items: readonly unknown[],
  nextCursor?: string,
): Readonly<Record<string, unknown>> {
  return {
    resource: "queues",
    items,
    ...(nextCursor === undefined ? {} : { next_cursor: nextCursor }),
  };
}

function queuesClient(fetcher: typeof fetch): ContractClient {
  return new ContractClient({
    baseUrl: BASE_URL,
    session: {
      credential: "bearer",
      permissions: ["platform.queues.read"],
      roles: ["platform_operator"],
      selectedTenantId: TENANT_ID,
      csrfToken: "must-not-be-forwarded",
    },
    fetcher,
    newIdempotencyKey: () => "must-not-be-used-000001",
  });
}

function renderQueues(client: ContractClient, path = "/ops/queues") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <PlatformOpsWorkspace client={client} routeId="ops-queues" />
    </MemoryRouter>,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Platform operasyon collection cursor pager", () => {
  it("exact GET/URL/header semantiğiyle boş ara sayfayı ve klavyeden ileri/geri gezinmeyi korur", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(String(input));
      const cursor = url.searchParams.get("cursor");
      const headers = new Headers(init?.headers);
      expect(url.pathname).toBe("/v1/admin/ops/queues");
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
      if (cursor === null) return jsonResponse(opsPage([opsItem("İlk kayıt")], CURSOR_A));
      if (cursor === CURSOR_A) return jsonResponse(opsPage([], CURSOR_B));
      if (cursor === CURSOR_B) return jsonResponse(opsPage([opsItem("Son kayıt")]));
      throw new Error("Beklenmeyen cursor");
    });

    renderQueues(queuesClient(fetcher), `/ops/queues?tenant_id=${TENANT_ID}`);
    const region = await screen.findByRole("region", { name: "Live operations records" });
    expect(await within(region).findByText("İlk kayıt")).toBeInTheDocument();
    expect(region).toHaveAttribute("aria-busy", "false");

    const nav = within(region).getByRole("navigation", { name: "Operations result pages" });
    expect(within(nav).getByRole("button", { name: "First page" })).toBeDisabled();
    expect(within(nav).getByRole("button", { name: "Previous" })).toBeDisabled();
    expect(nav.querySelector("[aria-current='page']")).toHaveTextContent("First page");

    const next = within(nav).getByRole("button", { name: "Next" });
    next.focus();
    await user.keyboard("{Enter}");
    expect(await within(region).findByText("No records found")).toBeInTheDocument();
    expect(nav.querySelector("[aria-current='page']")).toHaveTextContent("Page 2");
    expect(within(nav).getByRole("button", { name: "Next" })).toBeEnabled();

    await user.click(within(nav).getByRole("button", { name: "Next" }));
    expect(await within(region).findByText("Son kayıt")).toBeInTheDocument();
    expect(nav.querySelector("[aria-current='page']")).toHaveTextContent("Page 3");

    const previous = within(nav).getByRole("button", { name: "Previous" });
    previous.focus();
    await user.keyboard("{Enter}");
    expect(await within(region).findByText("No records found")).toBeInTheDocument();
    await user.click(within(nav).getByRole("button", { name: "Previous" }));
    expect(await within(region).findByText("İlk kayıt")).toBeInTheDocument();

    expect(fetcher.mock.calls.map(([input]) => String(input))).toEqual([
      `${BASE_URL}/v1/admin/ops/queues?limit=50&tenant_id=${TENANT_ID}`,
      `${BASE_URL}/v1/admin/ops/queues?limit=50&cursor=${CURSOR_A}&tenant_id=${TENANT_ID}`,
      `${BASE_URL}/v1/admin/ops/queues?limit=50&cursor=${CURSOR_B}&tenant_id=${TENANT_ID}`,
      `${BASE_URL}/v1/admin/ops/queues?limit=50&cursor=${CURSOR_A}&tenant_id=${TENANT_ID}`,
      `${BASE_URL}/v1/admin/ops/queues?limit=50&tenant_id=${TENANT_ID}`,
    ]);
  });

  it("loading sırasında eşzamanlı çift navigation'ı kilitler ve named kontrolleri disabled tutar", async () => {
    let resolveSecond: ((value: Response) => void) | undefined;
    let secondSignal: AbortSignal | null | undefined;
    const fetcher = vi.fn<typeof fetch>(async (_input, init) => {
      if (fetcher.mock.calls.length === 1) {
        return jsonResponse(opsPage([opsItem("Başlangıç")], CURSOR_A));
      }
      secondSignal = init?.signal;
      return await new Promise<Response>((resolve) => {
        resolveSecond = resolve;
      });
    });

    renderQueues(queuesClient(fetcher));
    const region = await screen.findByRole("region", { name: "Live operations records" });
    expect(await within(region).findByText("Başlangıç")).toBeInTheDocument();
    const nav = within(region).getByRole("navigation", { name: "Operations result pages" });
    const next = within(nav).getByRole("button", { name: "Next" });

    act(() => {
      next.click();
      next.click();
    });
    await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(2));
    expect(region).toHaveAttribute("aria-busy", "true");
    expect(within(region).getByText("Loading")).toBeInTheDocument();
    for (const button of within(nav).getAllByRole("button")) expect(button).toBeDisabled();
    expect(secondSignal).toBeDefined();

    await act(async () => {
      resolveSecond?.(jsonResponse(opsPage([opsItem("Yükleme tamam")])));
      await Promise.resolve();
    });
    expect(await within(region).findByText("Yükleme tamam")).toBeInTheDocument();
    expect(region).toHaveAttribute("aria-busy", "false");
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it("self-referencing next cursor'ı fail-closed reddeder", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse(opsPage([opsItem()], CURSOR_A)));
    renderQueues(queuesClient(fetcher), `/ops/queues?cursor=${CURSOR_A}`);

    const region = await screen.findByRole("region", { name: "Live operations records" });
    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("invalid_cursor_chain");
    expect(within(region).queryByRole("table")).not.toBeInTheDocument();
    expect(within(region).getByRole("button", { name: "Retry this page" })).toBeEnabled();
    expect(within(region).getByRole("button", { name: "Next" })).toBeDisabled();
  });

  it("aktif back-stack içine dönen cursor cycle'ını fail-closed reddeder", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === null) return jsonResponse(opsPage([opsItem("Bir")], CURSOR_A));
      if (cursor === CURSOR_A) return jsonResponse(opsPage([opsItem("İki")], CURSOR_B));
      return jsonResponse(opsPage([opsItem("Üç")], CURSOR_A));
    });
    renderQueues(queuesClient(fetcher));

    expect(await screen.findByText("Bir")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByText("İki")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("invalid_cursor_chain");
    expect(screen.queryByText("Üç")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Previous" })).toBeEnabled();
  });

  it("hata sonrası aynı cursor'ı güvenle retry eder, çift retry'ı bastırır ve history'yi korur", async () => {
    const user = userEvent.setup();
    let cursorAAttempts = 0;
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const cursor = new URL(String(input)).searchParams.get("cursor");
      if (cursor === null) return jsonResponse(opsPage([opsItem("İlk")], CURSOR_A));
      cursorAAttempts += 1;
      if (cursorAAttempts === 1) {
        return jsonResponse({
          error: {
            code: "ops_page_unavailable",
            message: "secret +905551112233",
            request_id: ITEM_ID,
            retryable: true,
          },
        }, 503);
      }
      return jsonResponse(opsPage([opsItem("Kurtarılan")]));
    });
    renderQueues(queuesClient(fetcher));

    expect(await screen.findByText("İlk")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Next" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("ops_page_unavailable");
    expect(alert).not.toHaveTextContent("+905551112233");
    const retry = screen.getByRole("button", { name: "Retry this page" });
    act(() => {
      retry.click();
      retry.click();
    });
    expect(await screen.findByText("Kurtarılan")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(screen.getByRole("button", { name: "Previous" })).toBeEnabled();

    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("İlk")).toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(4);
  });

  it("abort'u önemsemeyen eski client'ın geç success sonucunun yeni state'i ezmesini engeller", async () => {
    let resolveOld: ((value: Response) => void) | undefined;
    let oldSignal: AbortSignal | null | undefined;
    const oldFetcher = vi.fn<typeof fetch>((_input, init) => {
      oldSignal = init?.signal;
      return new Promise<Response>((resolve) => {
        resolveOld = resolve;
      });
    });
    const newFetcher = vi.fn<typeof fetch>(async () => jsonResponse(opsPage([opsItem("Yeni sonuç")])));
    const view = renderQueues(queuesClient(oldFetcher));
    expect(await screen.findByText("Loading")).toBeInTheDocument();

    view.rerender(
      <MemoryRouter>
        <PlatformOpsWorkspace client={queuesClient(newFetcher)} routeId="ops-queues" />
      </MemoryRouter>,
    );
    expect(await screen.findByText("Yeni sonuç")).toBeInTheDocument();
    expect(oldSignal?.aborted).toBe(true);

    await act(async () => {
      resolveOld?.(jsonResponse(opsPage([opsItem("Eski sonuç")])));
      await Promise.resolve();
    });
    expect(screen.getByText("Yeni sonuç")).toBeInTheDocument();
    expect(screen.queryByText("Eski sonuç")).not.toBeInTheDocument();
  });

  it.each([
    ["fazladan page alanı", { ...opsPage([opsItem()]), internal_secret: "+905551112233" }],
    ["yanlış resource", { resource: "dlq", items: [opsItem()] }],
    ["fazladan item alanı", opsPage([{ ...opsItem(), payload: "+905551112233" }])],
  ])("%s response ihlalini fail-closed reddeder", async (_name, payload) => {
    renderQueues(queuesClient(vi.fn<typeof fetch>(async () => jsonResponse(payload))));
    const region = await screen.findByRole("region", { name: "Live operations records" });
    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("invalid_response");
    expect(region).not.toHaveTextContent("+905551112233");
    expect(within(region).queryByRole("table")).not.toBeInTheDocument();
    expect(within(region).getByRole("button", { name: "Retry this page" })).toBeEnabled();
  });

  it("sunucu 403 sonucunu permission state olarak gösterir ve retry açmaz", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => jsonResponse({
      error: {
        code: "permission_denied",
        message: "internal authorization detail",
        request_id: ITEM_ID,
        retryable: false,
      },
    }, 403));
    renderQueues(queuesClient(fetcher));

    const region = await screen.findByRole("region", { name: "Live operations records" });
    const alert = await within(region).findByRole("alert");
    expect(alert).toHaveTextContent("Permission required");
    expect(alert).not.toHaveTextContent("internal authorization detail");
    expect(within(region).queryByRole("button", { name: "Retry this page" })).not.toBeInTheDocument();
    const nav = within(region).getByRole("navigation", { name: "Operations result pages" });
    for (const button of within(nav).getAllByRole("button")) expect(button).toBeDisabled();
  });
});
