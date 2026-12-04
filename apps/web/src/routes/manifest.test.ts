import { describe, expect, it } from "vitest";

import { buildRoute, routeManifest } from "./manifest";

const plannedPaths = [
  "/login", "/auth/mfa", "/auth/esign", "/onboarding", "/dashboard",
  "/send/quick", "/campaigns", "/campaigns/new", "/campaigns/:id", "/templates",
  "/contacts", "/lists", "/segments", "/imports", "/headers", "/messages",
  "/messages/:id", "/consents", "/inbound", "/otp", "/wallet", "/ledger",
  "/payments", "/invoices", "/reports/delivery", "/reports/cost",
  "/reports/compliance", "/audit/evidence", "/developers/api-keys",
  "/developers/webhooks", "/developers/sandbox", "/developers/docs",
  "/developers/smpp", "/settings/company", "/settings/team", "/settings/security",
  "/settings/domains", "/settings/integrations", "/ops/overview", "/ops/tenants",
  "/ops/tenants/:id", "/ops/onboarding", "/ops/header-reviews",
  "/ops/content-reviews", "/ops/iys", "/ops/kep", "/ops/esign", "/ops/providers",
  "/ops/routes", "/ops/traffic", "/ops/queues", "/ops/dlq", "/ops/pricing",
  "/ops/taxes", "/ops/payments", "/ops/invoices", "/ops/settlements", "/ops/audit",
  "/ops/evidence", "/ops/incidents", "/ops/system",
] as const;

describe("routeManifest", () => {
  it("planın 11. bölümündeki tüm rotaları eksiksiz ve fazlasız içerir", () => {
    expect(routeManifest.map((route) => route.path).sort()).toEqual([...plannedPaths].sort());
  });

  it("benzersiz id ve path kullanır", () => {
    const ids = routeManifest.map((route) => route.id);
    const paths = routeManifest.map((route) => route.path);

    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(paths).size).toBe(paths.length);
  });

  it("planlanan veya placeholder rota bırakmaz ve gerçek yetenek derinliğini sayar", () => {
    expect(routeManifest.some((route) => (route.maturity as string) === "planned")).toBe(false);
    expect(routeManifest.some((route) => (route.maturity as string) === "scaffolded")).toBe(false);
    expect(routeManifest.some((route) => (route.maturity as string) === "implemented")).toBe(false);
    expect(routeManifest.some((route) => (route.component as string) === "module-placeholder")).toBe(false);
    expect(routeManifest.filter((route) => route.maturity === "write-backed")).toHaveLength(25);
    expect(routeManifest.filter((route) => route.maturity === "mixed")).toHaveLength(4);
    expect(routeManifest.filter((route) => route.maturity === "read-only")).toHaveLength(31);
    expect(routeManifest.filter((route) => route.maturity === "fail-closed")).toHaveLength(1);
    expect(routeManifest.filter((route) => route.component === "operations")).toHaveLength(52);
    expect(routeManifest.filter((route) => route.component === "quick-send")).toHaveLength(1);
  });

  it("kritik eksik ve salt-okunur yüzeyleri tamamlanmış gibi işaretlemez", () => {
    const maturity = (id: (typeof routeManifest)[number]["id"]) =>
      routeManifest.find((route) => route.id === id)?.maturity;

    expect(maturity("quick-send")).toBe("write-backed");
    expect(maturity("templates")).toBe("mixed");
    expect(maturity("otp")).toBe("fail-closed");
    expect(maturity("company-settings")).toBe("write-backed");
    expect(maturity("team-settings")).toBe("read-only");
    expect(maturity("ops-dlq")).toBe("read-only");
    expect(maturity("delivery-reports")).toBe("write-backed");
    expect(maturity("cost-reports")).toBe("write-backed");
    expect(maturity("compliance-reports")).toBe("write-backed");
    expect(maturity("ops-settlements")).toBe("write-backed");
  });

  it("platform rotalarında tenant rolü, tenant rotalarında platform rolü taşımaz", () => {
    for (const route of routeManifest) {
      if (route.scope === "platform") {
        expect(route.allowedRoles.length).toBeGreaterThan(0);
        expect(route.allowedRoles.every((role) => role.startsWith("platform_"))).toBe(true);
      }

      if (route.scope === "tenant") {
        expect(route.allowedRoles.length).toBeGreaterThan(0);
        expect(route.allowedRoles.every((role) => !role.startsWith("platform_"))).toBe(true);
      }
    }
  });

  it("dinamik parametreleri URL-safe biçimde üretir", () => {
    expect(buildRoute("message-detail", { id: "mesaj/42" })).toBe("/messages/mesaj%2F42");
    expect(buildRoute("ops-tenant-detail", { id: "tenant 1" })).toBe("/ops/tenants/tenant%201");
  });

  it("kritik tenant ve platform rol matrisini en az yetkiyle uygular", () => {
    const canOpen = (id: (typeof routeManifest)[number]["id"], role: string) => {
      const route = routeManifest.find((candidate) => candidate.id === id);
      return route !== undefined && (route.allowedRoles as readonly string[]).includes(role);
    };

    expect(canOpen("campaigns", "owner")).toBe(true);
    expect(canOpen("wallet", "finance")).toBe(true);
    expect(canOpen("campaigns", "finance")).toBe(false);
    expect(canOpen("headers", "compliance")).toBe(true);
    expect(canOpen("messages", "reporter")).toBe(true); // analyst/read-only karşılığı
    expect(canOpen("api-keys", "developer")).toBe(true);
    expect(canOpen("ops-queues", "platform_operator")).toBe(true);
    expect(canOpen("ops-pricing", "platform_operator")).toBe(false);
    expect(canOpen("ops-pricing", "platform_finance")).toBe(true);
    expect(canOpen("ops-audit", "platform_auditor")).toBe(true);
    expect(canOpen("ops-system", "platform_auditor")).toBe(false);
  });
});
