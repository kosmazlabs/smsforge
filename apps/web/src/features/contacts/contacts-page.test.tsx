import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { RouterProvider } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { RuntimeConfigProvider } from "../../config/runtime-config-context";
import { createAppRouter } from "../../routes/router";

const TENANT_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abcd";
const CUSTOM_FIELD_ID = "018f4c2a-1b2c-7d8e-9f01-23456789abd4";
const runtimeConfig = {
  environment: "test" as const,
  apiBaseUrl: "https://control.internal.example",
  supabaseUrl: "https://supabase.internal.example",
  supabasePublishableKey: "local-publishable-test-key",
};

interface CustomFieldRequest {
  readonly field_key: string;
  readonly display_name: string;
  readonly data_type: "text" | "number" | "boolean" | "date" | "enum";
  readonly validation_rules: Readonly<Record<string, unknown>>;
}

function jsonResponse(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function projection(input: CustomFieldRequest) {
  return {
    id: CUSTOM_FIELD_ID,
    ...input,
    status: "active",
    created_at: "2026-08-24T00:00:00Z",
    updated_at: "2026-08-24T00:00:01Z",
  };
}

function renderContacts(permissions: readonly string[], fetcher: typeof fetch) {
  window.history.replaceState({}, "", "/contacts");
  const router = createAppRouter({
    authorizedTenantSession: {
      tenantId: TENANT_ID,
      credential: "bff_session",
      csrfToken: "csrf-custom-field-token",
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

async function fillCustomField(
  user: ReturnType<typeof userEvent.setup>,
  displayName = "Priority tier",
) {
  await screen.findByText("No contacts yet.");
  await user.type(screen.getByLabelText("Field key"), "priority_tier");
  await user.type(screen.getByLabelText("Display name"), displayName);
  await user.selectOptions(screen.getByLabelText("Data type"), "enum");
  fireEvent.change(screen.getByLabelText("Validation rules (JSON object)"), {
    target: { value: '{"allowed":["standard","priority"]}' },
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

describe("/contacts custom-field create surface", () => {
  it("posts the exact contract and renders only validated authoritative metadata", async () => {
    const user = userEvent.setup();
    let capturedInit: RequestInit | undefined;
    const fetcher = vi.fn<typeof fetch>(async (request, init) => {
      const path = new URL(String(request)).pathname;
      if ((init?.method ?? "GET") === "GET") {
        expect(path).toBe("/v1/contacts");
        return jsonResponse({ items: [] });
      }
      expect(path).toBe("/v1/contact-custom-fields");
      capturedInit = init;
      return jsonResponse(projection(JSON.parse(String(init?.body)) as CustomFieldRequest), 201);
    });
    const { router } = renderContacts(["contacts.read", "contacts.manage"], fetcher);

    await fillCustomField(user);
    await user.click(screen.getByRole("button", { name: "Create custom field" }));

    expect(await screen.findByText(/created with the server's exact 201 response/))
      .toHaveTextContent("authoritative metadata");
    expect(JSON.parse(String(capturedInit?.body))).toEqual({
      field_key: "priority_tier",
      display_name: "Priority tier",
      data_type: "enum",
      validation_rules: { allowed: ["standard", "priority"] },
    });
    const headers = new Headers(capturedInit?.headers);
    expect(headers.get("Idempotency-Key")).toMatch(/^[A-Za-z0-9._:-]{16,128}$/);
    expect(headers.get("X-Tenant-ID")).toBe(TENANT_ID);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-custom-field-token");
    expect(headers.get("Content-Type")).toBe("application/json");
    const metadata = screen.getByLabelText("Created custom field metadata");
    expect(within(metadata).getByText(CUSTOM_FIELD_ID)).toBeInTheDocument();
    expect(within(metadata).getByText("priority_tier")).toBeInTheDocument();
    expect(within(metadata).getByText("enum")).toBeInTheDocument();
    expect(within(metadata).queryByText("Priority tier")).not.toBeInTheDocument();
    expect(fetcher).toHaveBeenCalledTimes(2);
    router.dispose();
  });

  it("reuses one key across network/5xx ambiguity and rotates it after input changes", async () => {
    const user = userEvent.setup();
    const mutations: Array<{ readonly key: string; readonly body: CustomFieldRequest }> = [];
    const fetcher = vi.fn<typeof fetch>(async (request, init) => {
      const path = new URL(String(request)).pathname;
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ items: [] });
      expect(path).toBe("/v1/contact-custom-fields");
      const body = JSON.parse(String(init?.body)) as CustomFieldRequest;
      mutations.push({
        key: new Headers(init?.headers).get("Idempotency-Key") ?? "",
        body,
      });
      if (mutations.length === 1) throw new TypeError("ambiguous network failure");
      if (mutations.length === 2) {
        return jsonResponse({
          error: {
            code: "service_unavailable",
            message: "sensitive upstream detail",
            request_id: CUSTOM_FIELD_ID,
            retryable: true,
          },
        }, 503);
      }
      return jsonResponse(projection(body), 201);
    });
    const { router } = renderContacts(["contacts.read", "contacts.manage"], fetcher);

    await fillCustomField(user);
    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_response");

    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("service_unavailable");

    await user.clear(screen.getByLabelText("Display name"));
    await user.type(screen.getByLabelText("Display name"), "Priority customer group");
    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    expect(await screen.findByText(/created with the server's exact 201 response/))
      .toBeInTheDocument();

    expect(mutations).toHaveLength(3);
    expect(mutations[0]?.key).toBe(mutations[1]?.key);
    expect(mutations[2]?.key).not.toBe(mutations[1]?.key);
    expect(mutations[2]?.body.display_name).toBe("Priority customer group");
    router.dispose();
  });

  it("clears the key after a definitive 4xx before an unchanged retry", async () => {
    const user = userEvent.setup();
    const keys: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (_request, init) => {
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ items: [] });
      const body = JSON.parse(String(init?.body)) as CustomFieldRequest;
      keys.push(new Headers(init?.headers).get("Idempotency-Key") ?? "");
      if (keys.length === 1) {
        return jsonResponse({
          error: {
            code: "custom_field_conflict",
            message: "sensitive upstream detail",
            request_id: CUSTOM_FIELD_ID,
            retryable: false,
          },
        }, 409);
      }
      return jsonResponse(projection(body), 201);
    });
    const { router } = renderContacts(["contacts.read", "contacts.manage"], fetcher);

    await fillCustomField(user);
    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("custom_field_conflict");
    expect(alert).not.toHaveTextContent("sensitive upstream detail");
    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    expect(await screen.findByText(/created with the server's exact 201 response/))
      .toBeInTheDocument();

    expect(keys).toHaveLength(2);
    expect(keys[1]).not.toBe(keys[0]);
    router.dispose();
  });

  it("rejects malformed or over-property rules before issuing a mutation", async () => {
    const user = userEvent.setup();
    let mutationCalls = 0;
    const fetcher = vi.fn<typeof fetch>(async (_request, init) => {
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ items: [] });
      mutationCalls += 1;
      throw new Error("mutation must not be called");
    });
    const { router } = renderContacts(["contacts.read", "contacts.manage"], fetcher);

    await fillCustomField(user);
    const form = screen.getByRole("form", { name: "Create custom field" });
    fireEvent.change(screen.getByLabelText("Validation rules (JSON object)"), {
      target: { value: "[]" },
    });
    fireEvent.submit(form);
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_request");

    const tooManyRules = Object.fromEntries(
      Array.from({ length: 65 }, (_, index) => [`rule_${index}`, true]),
    );
    fireEvent.change(screen.getByLabelText("Validation rules (JSON object)"), {
      target: { value: JSON.stringify(tooManyRules) },
    });
    fireEvent.submit(form);
    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_request");
    expect(mutationCalls).toBe(0);
    router.dispose();
  });

  it("locks duplicate submits and suppresses an aborted stale success after input change", async () => {
    const user = userEvent.setup();
    let mutationSignal: AbortSignal | undefined;
    let resolveMutation!: (response: Response) => void;
    const deferred = new Promise<Response>((resolve) => {
      resolveMutation = resolve;
    });
    let mutationCalls = 0;
    const requestBody: CustomFieldRequest = {
      field_key: "priority_tier",
      display_name: "Priority tier",
      data_type: "enum",
      validation_rules: { allowed: ["standard", "priority"] },
    };
    const fetcher = vi.fn<typeof fetch>(async (_request, init) => {
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ items: [] });
      mutationCalls += 1;
      mutationSignal = init?.signal ?? undefined;
      return await deferred;
    });
    const { router } = renderContacts(["contacts.read", "contacts.manage"], fetcher);

    await fillCustomField(user);
    const form = screen.getByRole("form", { name: "Create custom field" });
    act(() => {
      fireEvent.submit(form);
      fireEvent.submit(form);
    });
    expect(mutationCalls).toBe(1);

    await user.type(screen.getByLabelText("Display name"), " changed");
    expect(mutationSignal?.aborted).toBe(true);
    await act(async () => {
      resolveMutation(jsonResponse(projection(requestBody), 201));
      await deferred;
    });
    expect(screen.queryByText(/created with the server's exact 201 response/))
      .not.toBeInTheDocument();
    expect(screen.queryByLabelText("Created custom field metadata"))
      .not.toBeInTheDocument();
    router.dispose();
  });

  it("aborts an in-flight mutation on unmount and emits no mutation without manage permission", async () => {
    const user = userEvent.setup();
    let mutationSignal: AbortSignal | undefined;
    const never = new Promise<Response>(() => undefined);
    const fetcher = vi.fn<typeof fetch>(async (_request, init) => {
      if ((init?.method ?? "GET") === "GET") return jsonResponse({ items: [] });
      mutationSignal = init?.signal ?? undefined;
      return await never;
    });
    const managed = renderContacts(["contacts.read", "contacts.manage"], fetcher);
    await fillCustomField(user);
    await user.click(screen.getByRole("button", { name: "Create custom field" }));
    await waitFor(() => expect(mutationSignal).toBeDefined());
    managed.unmount();
    managed.router.dispose();
    expect(mutationSignal?.aborted).toBe(true);

    const readOnlyFetcher = vi.fn<typeof fetch>(async () => jsonResponse({ items: [] }));
    const readOnly = renderContacts(["contacts.read"], readOnlyFetcher);
    expect(await screen.findByText("Read-only: contacts.manage permission is required."))
      .toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create custom field" })).toBeDisabled();
    fireEvent.submit(screen.getByRole("form", { name: "Create custom field" }));
    await waitFor(() => expect(readOnlyFetcher).toHaveBeenCalledTimes(1));
    readOnly.router.dispose();
  });
});
