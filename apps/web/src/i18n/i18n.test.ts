import { describe, expect, it } from "vitest";

import { getLocalizedModule, operationalModules, type OperationalRouteId } from "../features/operations/module-catalog";
import { en } from "./en";
import { getActiveLocale, pickLocale, setActiveLocale, translate } from "./index";
import { routeTitlesEn, routeTitlesTr, translateRouteTitle } from "./route-titles";
import { tr } from "./tr";

const TURKISH_DIACRITICS = /[ğüşöçıĞÜŞÖÇİ]/;

describe("i18n EN default + TR parity", () => {
  it("defaults to English with zero Turkish character leakage across all keys and 52 operational modules", () => {
    setActiveLocale("en");
    expect(getActiveLocale()).toBe("en");
    expect(pickLocale("Hello", "Merhaba")).toBe("Hello");
    expect(pickLocale("Hello", "Merhaba", "tr")).toBe("Merhaba");
    for (const [key, value] of Object.entries(en)) {
      expect(value, `English key ${key} must be non-empty`).not.toBe("");
      expect(value, `English key ${key} leaked Turkish characters`).not.toMatch(TURKISH_DIACRITICS);
    }
    for (const [key, value] of Object.entries(routeTitlesEn)) {
      expect(value, `English route title ${key} must be non-empty`).not.toBe("");
      expect(value, `English route title ${key} leaked Turkish characters`).not.toMatch(TURKISH_DIACRITICS);
    }
    for (const [id, mod] of Object.entries(operationalModules)) {
      const texts = [
        mod.eyebrow,
        mod.description,
        mod.resourceName,
        mod.backendDependency,
        ...mod.capabilities,
        ...(mod.filters ?? []),
        ...(mod.columns ?? []),
        ...(mod.dangerousAction ? [mod.dangerousAction.label] : []),
      ];
      for (const text of texts) {
        expect(text, `English module ${id} leaked Turkish characters`).not.toMatch(TURKISH_DIACRITICS);
      }
      const trMod = getLocalizedModule(id as OperationalRouteId, "tr");
      expect(trMod.eyebrow, `Turkish module ${id} eyebrow`).not.toBe("");
      expect(trMod.description, `Turkish module ${id} description`).not.toBe("");
    }
  });

  it("maintains 100% key parity between en and tr catalogs", () => {
    expect(Object.keys(tr).sort()).toEqual(Object.keys(en).sort());
    expect(Object.keys(routeTitlesTr).sort()).toEqual(Object.keys(routeTitlesEn).sort());
    expect(translate("app.name", "en")).toBe("SMSForge");
    expect(translate("auth.login.submit", "en")).toBe("Sign in");
    expect(translate("auth.login.submit", "tr")).toBe("Giriş yap");
    expect(translateRouteTitle("route.campaigns", "en")).toBe("Campaigns");
    expect(translateRouteTitle("route.campaigns", "tr")).toBe("Kampanyalar");
  });
});
