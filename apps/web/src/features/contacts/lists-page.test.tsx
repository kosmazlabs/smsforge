import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const LIST_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd0";
const CONTACT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd1";
const TAG_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd2";
const SECOND_TAG_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd3";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

const list = {
  id: LIST_ID,
  name: "Kampanya hedefleri",
  description: "PII içermeyen test listesi",
  status: "active",
  created_at: "2026-08-24T00:00:00Z",
  updated_at: "2026-08-24T00:00:00Z",
};

const contact = {
  id: CONTACT_ID,
  source: "manual",
  msisdn: "905551112233",
  first_name: "Gizli",
  status: "active",
  created_at: "2026-08-24T00:00:00Z",
  updated_at: "2026-08-24T00:00:00Z",
};

const tags = [
  {
    id: TAG_ID,
    name: "Öncelikli",
    color: "#175bcc",
    status: "active",
    created_at: "2026-08-24T00:00:00Z",
    updated_at: "2026-08-24T00:00:00Z",
  },
  {
    id: SECOND_TAG_ID,
    name: "Takip",
    color: "#cc4517",
    status: "active",
    created_at: "2026-08-24T00:00:00Z",
    updated_at: "2026-08-24T00:00:00Z",
  },
];

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function readResponse(path: string): Response {
  if (path === "/v1/contact-lists") return jsonResponse({ items: [list] });
  if (path === "/v1/contact-tags") return jsonResponse({ items: tags });
  if (path === "/v1/contacts") return jsonResponse({ items: [contact] });
  throw new Error(`Beklenmeyen GET yolu: ${path}`);
}

function renderLists(permissions: readonly string[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", "/lists");
  const router = createAppRouter({
    authorizedTenantSession: {
      tenantId: TENANT_ID,
      credential: "bff_session",
      csrfToken: "csrf-membership-token",
      permissions,
    },
    tenantFetcher: fetcher,
  });
  const view = render(
    <RuntimeConfigProvider value={runtimeConfig}>
      <RouterProvider router={router} />
    </RuntimeConfigProvider>,
  );
  return { router, ...view };
}

async function selectMembershipPair(user: ReturnType<typeof userEvent.setup>) {
  await screen.findByRole("option", { name: new RegExp(list.name) });
  await user.selectOptions(screen.getByLabelText("Target list"), LIST_ID);
  await user.selectOptions(screen.getByLabelText("PII-free contact"), CONTACT_ID);
}

async function selectContactTagPair(
  user: ReturnType<typeof userEvent.setup>,
  tagId = TAG_ID,
) {
  await screen.findByRole("option", { name: new RegExp(tags[0]?.name ?? "") });
  await user.selectOptions(
    screen.getByLabelText("PII-free contact to tag"),
    CONTACT_ID,
  );
  await user.selectOptions(screen.getByLabelText("Tag to add"), tagId);
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

describe("/lists contact-list membership command surface", () => {
  it("retries an ambiguous add with the same key and uses a new key for remove", async () => {
    const user = userEvent.setup();
    const mutations: Array<{ readonly method: string; readonly key: string; readonly body: BodyInit | null | undefined }> = [];
    let addAttempts = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      const method = init?.method ?? "GET";
      if (method === "GET") return readResponse(path);
      const headers = new Headers(init?.headers);
      mutations.push({
        method,
        key: headers.get("Idempotency-Key") ?? "",
        body: init?.body,
      });
      expect(path).toBe(`/v1/contact-lists/${LIST_ID}/members/${CONTACT_ID}`);
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(headers.get("X-CSRF-Token")).toBe("csrf-membership-token");
      if (method === "POST") {
        addAttempts += 1;
        if (addAttempts === 1) throw new TypeError("ambiguous network failure");
      }
      return new Response(null, { status: 204 });
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectMembershipPair(user);
    expect(screen.getByText(/does not list or infer existing memberships/i)).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Add to list" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_response");

    await user.click(screen.getByRole("button", { name: "Add to list" }));
    expect(await screen.findByText(/Add command accepted by the server with exact 204/)).toHaveTextContent(
      "not an authoritative membership list",
    );

    await user.click(screen.getByRole("button", { name: "Remove from list" }));
    expect(await screen.findByText(/Remove command accepted by the server with exact 204/)).toBeInTheDocument();

    expect(mutations.map((entry) => entry.method)).toEqual(["POST", "POST", "DELETE"]);
    expect(mutations[0]?.body).toBe("{}");
    expect(mutations[2]?.body).toBeUndefined();
    expect(mutations[0]?.key).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
    expect(mutations[1]?.key).toBe(mutations[0]?.key);
    expect(mutations[2]?.key).not.toBe(mutations[0]?.key);
    router.dispose();
  });

  it("suppresses same-render duplicate submission while one command is in flight", async () => {
    const user = userEvent.setup();
    let resolveMutation!: (response: Response) => void;
    const deferredMutation = new Promise<Response>((resolve) => {
      resolveMutation = resolve;
    });
    let mutationCalls = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if ((init?.method ?? "GET") === "GET") return readResponse(path);
      mutationCalls += 1;
      return await deferredMutation;
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectMembershipPair(user);
    const form = screen.getByRole("form", { name: "List membership command" });
    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });
    expect(mutationCalls).toBe(1);

    await act(async () => {
      resolveMutation(new Response(null, { status: 204 }));
      await deferredMutation;
    });
    expect(await screen.findByText(/Add command accepted by the server with exact 204/)).toBeInTheDocument();
    router.dispose();
  });

  it("loads PII-free choices but emits no mutation without contacts.manage", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(init?.method ?? "GET").toBe("GET");
      return readResponse(new URL(String(input)).pathname);
    });
    const { router } = renderLists(["contacts.read"], fetcher);

    expect(await screen.findByText("Read-only: contacts.manage permission is required.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Add to list" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Remove from list" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Add tag to contact" })).toBeDisabled();
    expect(screen.getByLabelText("PII-free contact to tag"))
      .not.toHaveTextContent("905551112233");
    fireEvent.submit(screen.getByRole("form", { name: "List membership command" }));
    fireEvent.submit(screen.getByRole("form", { name: "Add tag to contact command" }));
    await waitFor(() => expect(fetcher).toHaveBeenCalledTimes(3));
    expect(fetcher.mock.calls.every(([, init]) => (init?.method ?? "GET") === "GET")).toBe(true);
    router.dispose();
  });

  it("aborts an in-flight membership command when the workspace unmounts", async () => {
    const user = userEvent.setup();
    let mutationSignal: AbortSignal | undefined;
    const never = new Promise<Response>(() => undefined);
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if ((init?.method ?? "GET") === "GET") return readResponse(path);
      mutationSignal = init?.signal ?? undefined;
      return await never;
    });
    const { router, unmount } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectMembershipPair(user);
    await user.click(screen.getByRole("button", { name: "Add to list" }));
    await waitFor(() => expect(mutationSignal).toBeDefined());
    unmount();
    router.dispose();

    expect(mutationSignal?.aborted).toBe(true);
  });
});

describe("/lists contact-tag add command surface", () => {
  it("retries an ambiguous POST with the same key and rotates it after the pair changes", async () => {
    const user = userEvent.setup();
    const mutations: Array<{
      readonly path: string;
      readonly method: string;
      readonly key: string;
      readonly body: BodyInit | null | undefined;
    }> = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      const method = init?.method ?? "GET";
      if (method === "GET") return readResponse(path);
      const headers = new Headers(init?.headers);
      mutations.push({
        path,
        method,
        key: headers.get("Idempotency-Key") ?? "",
        body: init?.body,
      });
      expect(method).toBe("POST");
      expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
      expect(headers.get("X-CSRF-Token")).toBe("csrf-membership-token");
      expect(headers.get("Content-Type")).toBe("application/json");
      if (mutations.length === 1) throw new TypeError("ambiguous network failure");
      return new Response(null, { status: 204 });
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectContactTagPair(user);
    expect(screen.getByText(/does not fetch or infer existing contact-tag relationships/i))
      .toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_response");

    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));
    expect(await screen.findByText(/Add-tag command accepted by the server with exact 204/))
      .toHaveTextContent("not an authoritative contact-tag list");

    await user.selectOptions(screen.getByLabelText("Tag to add"), SECOND_TAG_ID);
    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));
    await waitFor(() => expect(mutations).toHaveLength(3));

    expect(mutations.map((entry) => entry.path)).toEqual([
      `/v1/contacts/${CONTACT_ID}/tags/${TAG_ID}`,
      `/v1/contacts/${CONTACT_ID}/tags/${TAG_ID}`,
      `/v1/contacts/${CONTACT_ID}/tags/${SECOND_TAG_ID}`,
    ]);
    expect(mutations.every((entry) => entry.method === "POST")).toBe(true);
    expect(mutations.every((entry) => entry.body === "{}")).toBe(true);
    expect(mutations[0]?.key).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
    expect(mutations[1]?.key).toBe(mutations[0]?.key);
    expect(mutations[2]?.key).not.toBe(mutations[1]?.key);
    expect(fetcher).toHaveBeenCalledTimes(6);
    router.dispose();
  });

  it("suppresses same-render duplicate tag submission while the POST is in flight", async () => {
    const user = userEvent.setup();
    let resolveMutation!: (response: Response) => void;
    const deferredMutation = new Promise<Response>((resolve) => {
      resolveMutation = resolve;
    });
    let mutationCalls = 0;
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if ((init?.method ?? "GET") === "GET") return readResponse(path);
      mutationCalls += 1;
      return await deferredMutation;
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectContactTagPair(user);
    const form = screen.getByRole("form", { name: "Add tag to contact command" });
    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });
    expect(mutationCalls).toBe(1);

    await act(async () => {
      resolveMutation(new Response(null, { status: 204 }));
      await deferredMutation;
    });
    expect(await screen.findByText(/Add-tag command accepted by the server with exact 204/))
      .toBeInTheDocument();
    router.dispose();
  });

  it("renders a canonical 409 code as failure without upstream detail or success", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if ((init?.method ?? "GET") === "GET") return readResponse(path);
      return jsonResponse({
        error: {
          code: "contact_tag_conflict",
          message: "sensitive upstream relation detail",
          request_id: "018f4c2a-1b2c-7d8e-9f01-23456789abef",
          retryable: false,
        },
      }, 409);
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectContactTagPair(user);
    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));

    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("contact_tag_conflict");
    expect(alert).not.toHaveTextContent("sensitive upstream relation detail");
    expect(screen.queryByText(/Add-tag command accepted by the server with exact 204/))
      .not.toBeInTheDocument();
    router.dispose();
  });

  it("aborts an in-flight contact-tag POST when the workspace unmounts", async () => {
    const user = userEvent.setup();
    let mutationSignal: AbortSignal | undefined;
    const never = new Promise<Response>(() => undefined);
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if ((init?.method ?? "GET") === "GET") return readResponse(path);
      mutationSignal = init?.signal ?? undefined;
      return await never;
    });
    const { router, unmount } = renderLists(
      ["contacts.read", "contacts.manage"],
      fetcher,
    );

    await selectContactTagPair(user);
    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));
    await waitFor(() => expect(mutationSignal).toBeDefined());
    unmount();
    router.dispose();

    expect(mutationSignal?.aborted).toBe(true);
  });

  it("suppresses a stale relation result when a reload removes the selected tag", async () => {
    const user = userEvent.setup();
    let tagReads = 0;
    let relationStarted = false;
    let resolveRelation!: (response: Response) => void;
    const relationResponse = new Promise<Response>((resolve) => {
      resolveRelation = resolve;
    });
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      const method = init?.method ?? "GET";
      if (method === "GET") {
        if (path === "/v1/contact-tags") {
          tagReads += 1;
          return jsonResponse({ items: tagReads === 1 ? tags : [tags[1]] });
        }
        return readResponse(path);
      }
      if (path === `/v1/contacts/${CONTACT_ID}/tags/${TAG_ID}`) {
        relationStarted = true;
        return await relationResponse;
      }
      if (path === "/v1/contact-tags") {
        return jsonResponse(tags[1], 201);
      }
      throw new Error(`Beklenmeyen mutasyon yolu: ${path}`);
    });
    const { router } = renderLists(["contacts.read", "contacts.manage"], fetcher);

    await selectContactTagPair(user);
    await user.click(screen.getByRole("button", { name: "Add tag to contact" }));
    await waitFor(() => expect(relationStarted).toBe(true));

    await user.type(screen.getByLabelText("Tag name"), "Yeni etiket");
    await user.click(screen.getByRole("button", { name: "Create tag" }));
    await waitFor(() => expect(tagReads).toBe(2));
    expect(screen.getByLabelText("Tag to add")).toHaveValue("");

    await act(async () => {
      resolveRelation(new Response(null, { status: 204 }));
      await relationResponse;
    });
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Add tag to contact" })).toBeDisabled();
    });
    expect(screen.queryByText(/Add-tag command accepted by the server with exact 204/))
      .not.toBeInTheDocument();
    router.dispose();
  });
});
