import { afterEach, describe, expect, it, vi } from "vitest";

import {
  BrowserAuthError,
  beginPendingMFAEnrollment,
  clearPendingMFA,
  changePendingPassword,
  consumeExchangedSession,
  getPendingMFASummary,
  hasPendingPasswordChange,
  logoutBrowserSession,
  refreshBrowserSession,
  resolvePostLoginRoute,
  signInAndExchange,
  verifyPendingMFA,
} from "./browser-auth";

const factorId = "91000000-0000-4000-8000-000000000001";
const challengeId = "92000000-0000-4000-8000-000000000001";
const totpSecret = "JBSWY3DPEHPK3PXP";
const csrfToken = "x".repeat(43);

function accessToken(aal: "aal1" | "aal2"): string {
  const encode = (value: unknown) => window.btoa(JSON.stringify(value))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  return `${encode({ alg: "ES256", kid: "synthetic" })}.${encode({ aal, sub: "synthetic-user" })}.${"c".repeat(86)}`;
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

function sessionPayload(token = csrfToken) {
  return { csrf_token: token, expires_at: new Date(Date.now() + 60 * 60 * 1_000).toISOString() };
}

afterEach(() => {
  clearPendingMFA();
  consumeExchangedSession();
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.restoreAllMocks();
});

describe("browser auth boundary", () => {
  const config = { supabaseUrl: "https://panel.example.test", apiBaseUrl: "https://panel.example.test",
    publishableKey: "sb_publishable_synthetic_fixture_key", email: "user@example.test", password: "synthetic-password" };

  it("requires the first password change before enrolling MFA and sends the new password only to GoTrue", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (path === "/auth/v1/token") return json({ access_token: accessToken("aal1"), user: { factors: [] } });
      if (path === "/v1/auth/setup") return json({ password_change_required: true, mfa_required: true });
      expect(path).toBe("/auth/v1/user");
      expect(init?.method).toBe("PUT");
      expect(JSON.parse(String(init?.body))).toEqual({ password: "New-password-for-fixture" });
      return json({ id: factorId });
    });
    await expect(signInAndExchange({ ...config, fetcher })).rejects.toMatchObject({ code: "password_change_required" });
    expect(hasPendingPasswordChange()).toBe(true);
    expect(getPendingMFASummary()).toBeUndefined();
    expect(consumeExchangedSession()).toBeUndefined();
    await expect(changePendingPassword({ ...config, fetcher }, "short", "short")).rejects.toMatchObject({ code: "invalid_new_password" });
    expect(fetcher).toHaveBeenCalledTimes(2);
    await changePendingPassword({ ...config, fetcher }, "New-password-for-fixture", "New-password-for-fixture");
    expect(hasPendingPasswordChange()).toBe(false);
    expect(consumeExchangedSession()).toBeUndefined();
    expect(fetcher).toHaveBeenCalledTimes(3);
    expect(window.localStorage.length + window.sessionStorage.length).toBe(0);
  });

  it("challenges an existing factor before changing a required password, without minting a BFF", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(String(input)).pathname;
      if (path === "/auth/v1/token") return json({ access_token: accessToken("aal1"),
        user: { factors: [{ id: factorId, factor_type: "totp", status: "verified" }] } });
      if (path === "/v1/auth/setup") return json({ password_change_required: true,
        mfa_required: new Headers(init?.headers).get("Authorization") !== `Bearer ${accessToken("aal2")}` });
      if (path.endsWith("/challenge")) return json({ id: challengeId });
      if (path.endsWith("/verify")) return json({ access_token: accessToken("aal2") });
      throw new Error("unexpected BFF exchange during first password setup");
    });
    await expect(signInAndExchange({ ...config, fetcher })).rejects.toMatchObject({ code: "mfa_required" });
    expect(hasPendingPasswordChange()).toBe(false);
    await expect(verifyPendingMFA({ ...config, fetcher }, "123456")).rejects.toMatchObject({ code: "password_change_required" });
    expect(hasPendingPasswordChange()).toBe(true);
    expect(getPendingMFASummary()).toBeUndefined();
    expect(consumeExchangedSession()).toBeUndefined();
  });

  it.each([401, 403, 503])("does not guess setup requirements when the server returns %s", async (status) => {
    const fetcher = vi.fn<typeof fetch>(async (input) => String(input).includes("/auth/v1/token")
      ? json({ access_token: accessToken("aal2") }) : json({ error: "denied" }, status));
    await expect(signInAndExchange({ ...config, fetcher })).rejects.toBeInstanceOf(BrowserAuthError);
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(hasPendingPasswordChange()).toBe(false);
    expect(getPendingMFASummary()).toBeUndefined();
    expect(consumeExchangedSession()).toBeUndefined();
  });

  it("ignores a late login response after cancellation even if fetch ignores abort", async () => {
    let release!: (value: Response) => void;
    const fetcher = vi.fn<typeof fetch>(() => new Promise<Response>((resolve) => { release = resolve; }));
    const pending = signInAndExchange({ ...config, fetcher });
    const rejected = expect(pending).rejects.toMatchObject({ code: "auth_attempt_cancelled" });
    clearPendingMFA();
    release(json({ access_token: accessToken("aal1") }));
    await rejected;
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(getPendingMFASummary()).toBeUndefined();
    expect(consumeExchangedSession()).toBeUndefined();
  });

  it("does not restore a cancelled MFA enrollment from a late response", async () => {
    const login = vi.fn<typeof fetch>(async (input) => String(input).includes("/auth/v1/token")
      ? json({ access_token: accessToken("aal1") }) : json({ password_change_required: false, mfa_required: true }));
    await expect(signInAndExchange({ ...config, fetcher: login })).rejects.toMatchObject({ code: "mfa_enrollment_required" });
    let release!: (value: Response) => void;
    const pending = beginPendingMFAEnrollment({ ...config, fetcher: () => new Promise<Response>((resolve) => { release = resolve; }) });
    const rejected = expect(pending).rejects.toMatchObject({ code: "auth_attempt_cancelled" });
    clearPendingMFA();
    release(json({ id: factorId, totp: { secret: totpSecret, uri: `otpauth://totp/test?secret=${totpSecret}` } }));
    await rejected;
    expect(getPendingMFASummary()).toBeUndefined();
  });

  it.each([true, false])("applies the larger cap only to TOTP enrollment (within cap=%s)", async (withinCap) => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const path = new URL(String(input)).pathname;
      if (path === "/auth/v1/token") return json({ access_token: accessToken("aal1") });
      if (path === "/v1/auth/setup") return json({ password_change_required: false, mfa_required: true });
      return json({ id: factorId, totp: { secret: totpSecret, uri: `otpauth://totp/test?secret=${totpSecret}`,
        qr_code: "q".repeat(withinCap ? 600_000 : 1_048_577) } });
    });
    await expect(signInAndExchange({ ...config, fetcher })).rejects.toMatchObject({ code: "mfa_enrollment_required" });
    const enrollment = beginPendingMFAEnrollment({ ...config, fetcher });
    if (withinCap) await expect(enrollment).resolves.toMatchObject({ enrollment: { secret: totpSecret } });
    else await expect(enrollment).rejects.toMatchObject({ code: "invalid_auth_response" });
  });

  it("rejects an oversized setup projection while reading, without a BFF exchange", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => String(input).includes("/auth/v1/token")
      ? json({ access_token: accessToken("aal2") })
      : json({ password_change_required: false, mfa_required: false, extra: "x".repeat(262_145) }));
    await expect(signInAndExchange({ ...config, fetcher })).rejects.toMatchObject({ code: "invalid_auth_response" });
    expect(fetcher).toHaveBeenCalledTimes(2);
    expect(consumeExchangedSession()).toBeUndefined();
  });

  it("routes a platform-only BFF identity to operations without consuming its CSRF secret", async () => {
    await signInAndExchange({
      supabaseUrl: "https://panel.example.test", apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key", email: "user@example.test", password: "synthetic-password",
      fetcher: vi.fn<typeof fetch>(async (input) => String(input).includes("/auth/v1/token")
        ? json({ access_token: accessToken("aal2") }) : String(input).endsWith("/v1/auth/setup")
          ? json({ password_change_required: false, mfa_required: false }) : json(sessionPayload(), 201)),
    });
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      expect(String(input)).toBe("https://panel.example.test/v1/admin/ops/session");
      expect(init).toEqual(expect.objectContaining({ method: "GET", credentials: "include", cache: "no-store", redirect: "error" }));
      expect(new Headers(init?.headers).has("Authorization")).toBe(false);
      return json({
        subject_id: factorId, credential: "bff_session", permissions: ["platform.queues.read"],
        roles: [{ membership_id: challengeId, role_code: "platform_operator", permissions: ["platform.queues.read"] }],
      });
    });
    expect(await resolvePostLoginRoute("https://panel.example.test", fetcher)).toBe("ops-overview");
    expect(fetcher).toHaveBeenCalledTimes(1);
    expect(consumeExchangedSession()).toEqual(expect.objectContaining({ csrfToken }));
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("uses a fresh tenant membership after explicit platform denial", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => String(input).endsWith("/v1/admin/ops/session")
      ? json({ error: "forbidden" }, 403)
      : json({ memberships: [{ tenant_id: factorId, permissions: ["tenant.read"] }] }));
    expect(await resolvePostLoginRoute("https://panel.example.test", fetcher)).toBe("dashboard");
    expect(fetcher.mock.calls.map(([url]) => String(url))).toEqual([
      "https://panel.example.test/v1/admin/ops/session", "https://panel.example.test/v1/memberships",
    ]);
  });

  it.each([401, 404, 500, 503])("does not turn platform HTTP %s into a guessed tenant route", async (status) => {
    const fetcher = vi.fn<typeof fetch>(async () => json({ error: "denied" }, status));
    await expect(resolvePostLoginRoute("https://panel.example.test", fetcher)).rejects.toBeInstanceOf(BrowserAuthError);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it.each([
    { credential: "bearer" }, { roles: [] }, { subject_id: "bad-id" },
    { roles: [{ membership_id: challengeId, role_code: "owner", permissions: [] }] },
    { roles: [{ membership_id: challengeId, role_code: "platform_admin", permissions: [], valid_until: "2000-01-01T00:00:00Z" }] },
  ])("rejects malformed or stale platform routing authority: %j", async (override) => {
    const fetcher = vi.fn<typeof fetch>(async () => json({
      subject_id: factorId, credential: "bff_session", permissions: ["platform.queues.read"],
      roles: [{ membership_id: challengeId, role_code: "platform_admin", permissions: ["platform.queues.read"] }],
      ...override,
    }));
    await expect(resolvePostLoginRoute("https://panel.example.test", fetcher)).rejects.toMatchObject({ code: "invalid_auth_response" });
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("does not manufacture a tenant when both access domains are empty", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => String(input).endsWith("/v1/admin/ops/session")
      ? json({}, 403) : json({ memberships: [] }));
    await expect(resolvePostLoginRoute("https://panel.example.test", fetcher)).rejects.toMatchObject({ code: "membership_required" });
  });

  it("sends the password only to Supabase and keeps the access token volatile", async () => {
    const calls: { readonly url: string; readonly init?: RequestInit }[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      calls.push({ url: String(input), ...(init === undefined ? {} : { init }) });
      if (calls.length === 1) return json({ access_token: accessToken("aal2"), token_type: "bearer" });
      if (calls.length === 2) return json({ password_change_required: false, mfa_required: false });
      return json(sessionPayload(), 201);
    });

    await signInAndExchange({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      email: " USER@EXAMPLE.TEST ",
      password: "synthetic-password",
      fetcher,
    });

    expect(calls.map((call) => call.url)).toEqual([
      "https://panel.example.test/auth/v1/token?grant_type=password",
      "https://panel.example.test/v1/auth/setup",
      "https://panel.example.test/v1/auth/session/exchange",
    ]);
    expect(JSON.parse(String(calls[0]?.init?.body))).toEqual({
      email: "user@example.test",
      password: "synthetic-password",
    });
    expect(calls[1]?.init?.body).toBeUndefined();
    expect(new Headers(calls[1]?.init?.headers).get("Authorization")).toBe(`Bearer ${accessToken("aal2")}`);
    expect(calls[1]?.init?.credentials).toBe("omit");
    expect(calls[2]?.init?.body).toBeUndefined();
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(consumeExchangedSession()).toEqual(expect.objectContaining({ csrfToken }));
    expect(consumeExchangedSession()).toBeUndefined();
  });

  it("requires a verified TOTP challenge before exchanging an AAL1 login", async () => {
    const calls: { readonly url: string; readonly init?: RequestInit }[] = [];
    const fetcher = vi.fn<typeof fetch>(async (input, init) => {
      calls.push({ url: String(input), ...(init === undefined ? {} : { init }) });
      switch (calls.length) {
        case 1:
          return json({
            access_token: accessToken("aal1"),
            user: { factors: [{ id: factorId, factor_type: "totp", status: "verified" }] },
          });
        case 2:
          return json({ password_change_required: false, mfa_required: true });
        case 3:
          return json({ id: challengeId });
        case 4:
          return json({ access_token: accessToken("aal2") });
        case 5:
          return json({ password_change_required: false, mfa_required: false });
        default:
          return json(sessionPayload(), 201);
      }
    });

    await expect(signInAndExchange({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      email: "user@example.test",
      password: "synthetic-password",
      fetcher,
    })).rejects.toMatchObject({ code: "mfa_required" } satisfies Partial<BrowserAuthError>);
    expect(getPendingMFASummary()).toEqual({ mode: "challenge", factorCount: 1 });
    expect(fetcher).toHaveBeenCalledTimes(2);

    await verifyPendingMFA({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      fetcher,
    }, "123456");

    expect(calls.map((call) => call.url)).toEqual([
      "https://panel.example.test/auth/v1/token?grant_type=password",
      "https://panel.example.test/v1/auth/setup",
      `https://panel.example.test/auth/v1/factors/${factorId}/challenge`,
      `https://panel.example.test/auth/v1/factors/${factorId}/verify`,
      "https://panel.example.test/v1/auth/setup",
      "https://panel.example.test/v1/auth/session/exchange",
    ]);
    expect(JSON.parse(String(calls[3]?.init?.body))).toEqual({
      challenge_id: challengeId,
      code: "123456",
    });
    expect(String(calls[2]?.init?.body)).not.toContain("123456");
    expect(String(calls[5]?.init?.body)).not.toContain("123456");
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
    expect(getPendingMFASummary()).toBeUndefined();
  });

  it("enrolls TOTP with a volatile reveal-once secret before verification", async () => {
    const fetcher = vi.fn<typeof fetch>(async (input) => {
      const path = new URL(String(input)).pathname;
      if (path.endsWith("/token")) {
        return json({ access_token: accessToken("aal1"), user: { factors: [] } });
      }
      if (path === "/v1/auth/setup") return json({ password_change_required: false, mfa_required: true });
      return json({
        id: factorId,
        type: "totp",
        totp: {
          secret: totpSecret,
          uri: `otpauth://totp/TopluSMS:user?secret=${totpSecret}&issuer=TopluSMS`,
        },
      });
    });
    await expect(signInAndExchange({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      email: "user@example.test",
      password: "synthetic-password",
      fetcher,
    })).rejects.toMatchObject({ code: "mfa_enrollment_required" } satisfies Partial<BrowserAuthError>);

    const summary = await beginPendingMFAEnrollment({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      fetcher,
    });
    expect(summary).toEqual({
      mode: "enroll",
      factorCount: 0,
      enrollment: expect.objectContaining({ secret: totpSecret }),
    });
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("fails closed on a malformed token before calling the BFF exchange", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => json({ access_token: "not-a-jwt" }));
    await expect(signInAndExchange({
      supabaseUrl: "https://panel.example.test",
      apiBaseUrl: "https://panel.example.test",
      publishableKey: "sb_publishable_synthetic_fixture_key",
      email: "user@example.test",
      password: "synthetic-password",
      fetcher,
    })).rejects.toMatchObject({ code: "invalid_auth_response" } satisfies Partial<BrowserAuthError>);
    expect(fetcher).toHaveBeenCalledTimes(1);
  });

  it("refreshes only with the HttpOnly-cookie transport contract", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => json(sessionPayload("y".repeat(43))));
    const result = await refreshBrowserSession(
      "https://panel.example.test",
      fetcher,
      new AbortController().signal,
    );
    expect(result.csrfToken).toBe("y".repeat(43));
    expect(fetcher).toHaveBeenCalledWith(
      new URL("https://panel.example.test/v1/auth/session/refresh"),
      expect.objectContaining({ method: "POST", credentials: "include", redirect: "error" }),
    );
  });

  it("logs out with the session-bound CSRF secret and no request body", async () => {
    const fetcher = vi.fn<typeof fetch>(async () => new Response(null, { status: 204 }));
    await logoutBrowserSession(
      "https://panel.example.test",
      "z".repeat(43),
      fetcher,
    );
    expect(fetcher).toHaveBeenCalledWith(
      new URL("https://panel.example.test/v1/auth/session/logout"),
      expect.objectContaining({
        method: "POST",
        credentials: "include",
        headers: expect.any(Object),
      }),
    );
    const init = fetcher.mock.calls[0]?.[1];
    expect(init?.body).toBeUndefined();
    expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("z".repeat(43));
  });
});
