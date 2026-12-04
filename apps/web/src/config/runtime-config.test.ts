import { describe, expect, it, vi } from "vitest";

import {
  RuntimeConfigError,
  loadRuntimeConfig,
  parseRuntimeConfig,
} from "./runtime-config";

const validConfig = {
  environment: "local",
  apiBaseUrl: "http://localhost:8080",
  supabaseUrl: "http://localhost:54321",
  supabasePublishableKey: "local-publishable-key-from-seed-output",
} as const;

function jsonResponse(body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

describe("parseRuntimeConfig", () => {
  it("yalnız beyaz listedeki public alanları kabul edip sonucu dondurur", () => {
    const parsed = parseRuntimeConfig(validConfig);

    expect(parsed).toEqual(validConfig);
    expect(Object.isFrozen(parsed)).toBe(true);
  });

  it("unknown ve secret görünümlü alanları reddeder", () => {
    expect(() => parseRuntimeConfig({
      ...validConfig,
      serviceRoleKey: "asla-browsera-girmemeli",
    })).toThrowError(RuntimeConfigError);
  });

  it("service_role JWT'sini publishable alanında da reddeder", () => {
    const header = btoa(JSON.stringify({ alg: "none", typ: "JWT" }));
    const payload = btoa(JSON.stringify({ role: "service_role" }));

    expect(() => parseRuntimeConfig({
      ...validConfig,
      supabasePublishableKey: header + "." + payload + ".unsigned-signature",
    })).toThrow(/service-role/i);
  });

  it("publishable formatında olmayan opaque anahtarı reddeder", () => {
    expect(() => parseRuntimeConfig({
      ...validConfig,
      supabasePublishableKey: "opaque-secret-looking-value-that-is-not-public",
    })).toThrow(/publishable/);
  });

  it("legacy anon JWT formatını kabul eder", () => {
    const header = btoa(JSON.stringify({ alg: "none", typ: "JWT" }));
    const payload = btoa(JSON.stringify({ role: "anon" }));

    expect(parseRuntimeConfig({
      ...validConfig,
      supabasePublishableKey: header + "." + payload + ".unsigned-signature",
    }).supabasePublishableKey).toContain(".");
  });

  it("production ortamında düz HTTP endpoint'lerini reddeder", () => {
    expect(() => parseRuntimeConfig({
      ...validConfig,
      environment: "production",
      supabasePublishableKey: "sb_publishable_production-test-value",
    })).toThrow(/HTTPS/);
  });

  it("URL içinde kullanıcı bilgisine izin vermez", () => {
    expect(() => parseRuntimeConfig({
      ...validConfig,
      apiBaseUrl: "https://user:password@example.test",
    })).toThrow(/credentials/);
  });
});

describe("loadRuntimeConfig", () => {
  it("aynı origin runtime dosyasını cache'siz ve JSON beklentisiyle yükler", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(jsonResponse(validConfig));

    await expect(loadRuntimeConfig(fetcher)).resolves.toEqual(validConfig);
    expect(fetcher).toHaveBeenCalledOnce();
    expect(fetcher).toHaveBeenCalledWith(
      "/runtime-config.json",
      expect.objectContaining({
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
        headers: { Accept: "application/json" },
      }),
    );
  });

  it("JSON olmayan cevabı ayrıştırmadan reddeder", async () => {
    const fetcher = vi.fn<typeof fetch>().mockResolvedValue(new Response("<html />", {
      status: 200,
      headers: { "content-type": "text/html" },
    }));

    await expect(loadRuntimeConfig(fetcher)).rejects.toMatchObject({
      code: "invalid_content_type",
    });
  });
});
