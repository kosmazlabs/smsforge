import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AppShell } from "../components/AppShell";
import { RuntimeConfigProvider } from "../config/runtime-config-context";
import { clearPendingMFA } from "../features/auth/browser-auth";
import { LocaleProvider, setActiveLocale } from "../i18n";
import { DashboardPage } from "./DashboardPage";
import { LoginPage } from "./LoginPage";
import { RuntimeConfigFailure } from "./RuntimeConfigFailure";

const localConfig = {
  environment: "local",
  apiBaseUrl: "http://localhost:8080",
  supabaseUrl: "http://localhost:54321",
  supabasePublishableKey: "local-publishable-key-from-seed-output",
} as const;

describe("core pages", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    clearPendingMFA();
    window.localStorage.clear();
    setActiveLocale("en");
  });

  it("shows first-password setup in English by default, sends password to Auth, and prompts re-login without touching storage", async () => {
    const user = userEvent.setup();
    const encode = (v: unknown) =>
      btoa(JSON.stringify(v)).replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
    const token = `${encode({ alg: "ES256", kid: "fixture" })}.${encode({ aal: "aal1", sub: "fixture-user" })}.${"c".repeat(86)}`;
    const paths: string[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      paths.push(path);
      let body: unknown;
      if (path === "/auth/v1/token") body = { access_token: token };
      else if (path === "/v1/auth/setup") body = { password_change_required: true, mfa_required: true };
      else {
        expect(path).toBe("/auth/v1/user");
        expect(init?.method).toBe("PUT");
        expect(JSON.parse(String(init?.body))).toEqual({ password: "Private-new-fixture-password" });
        body = { id: "fixture-user" };
      }
      return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    });
    vi.stubGlobal("fetch", fetcher);
    render(
      <LocaleProvider initialLocale="en">
        <RuntimeConfigProvider value={{ ...localConfig, supabasePublishableKey: "sb_publishable_synthetic_fixture_key" }}>
          <MemoryRouter><LoginPage /></MemoryRouter>
        </RuntimeConfigProvider>
      </LocaleProvider>,
    );
    await user.type(screen.getByRole("textbox", { name: /email address/i }), "user@example.test");
    await user.type(screen.getByLabelText(/^password$/i), "Initial-fixture-password");
    await user.click(screen.getByRole("button", { name: /sign in/i }));
    expect(await screen.findByRole("heading", { name: "Set your new password" })).toBeInTheDocument();
    await user.type(screen.getByLabelText("New password (at least 12 characters)"), "Private-new-fixture-password");
    await user.type(screen.getByLabelText("Confirm new password"), "Private-new-fixture-password");
    await user.click(screen.getByRole("button", { name: "Update password" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Sign in again with your new password");
    expect(screen.getByLabelText(/^password$/i)).toHaveValue("");
    expect(paths).toEqual(["/auth/v1/token", "/v1/auth/setup", "/auth/v1/user"]);
    expect(window.localStorage.length + window.sessionStorage.length).toBe(0);
  });

  it("renders accessible login fields and rejects short passwords client-side", async () => {
    const user = userEvent.setup();
    const fetcher = vi.fn<typeof fetch>();
    vi.stubGlobal("fetch", fetcher);
    render(
      <LocaleProvider initialLocale="en">
        <RuntimeConfigProvider value={localConfig}>
          <MemoryRouter><LoginPage /></MemoryRouter>
        </RuntimeConfigProvider>
      </LocaleProvider>,
    );

    await user.type(screen.getByRole("textbox", { name: /email address/i }), "test@example.test");
    await user.type(screen.getByLabelText(/^password$/i), "short");
    await user.click(screen.getByRole("button", { name: /sign in/i }));

    expect(await screen.findByRole("alert")).toHaveTextContent("invalid_credentials");
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("renders shell with skip link, main nav, dashboard title, and live EN/TR toggle", async () => {
    const user = userEvent.setup();
    render(
      <LocaleProvider initialLocale="en">
        <RuntimeConfigProvider value={localConfig}>
          <MemoryRouter initialEntries={["/dashboard"]}>
            <AppShell><DashboardPage /></AppShell>
          </MemoryRouter>
        </RuntimeConfigProvider>
      </LocaleProvider>,
    );

    expect(screen.getByRole("link", { name: /skip to main content/i })).toHaveAttribute("href", "#main-content");
    expect(screen.getByRole("navigation", { name: /main navigation/i })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 1, name: /overview/i })).toBeInTheDocument();

    // Switch live to Turkish and back to English
    await user.click(screen.getByRole("button", { name: "TR" }));
    expect(screen.getByRole("heading", { level: 1, name: /genel bakış/i })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "EN" }));
    expect(screen.getByRole("heading", { level: 1, name: /overview/i })).toBeInTheDocument();
  });

  it("never leaks raw error text on runtime config failure", () => {
    render(
      <LocaleProvider initialLocale="en">
        <RuntimeConfigFailure error={new Error("secret-value-should-not-leak")} />
      </LocaleProvider>,
    );

    expect(screen.getByRole("alert")).toHaveTextContent("unexpected_error");
    expect(screen.queryByText(/secret-value-should-not-leak/)).not.toBeInTheDocument();
  });
});
