import { describe, expect, it } from "vitest";

import styles from "../../styles.css?inline";

function contrast(foreground: string, background: string): number {
  const luminance = (hex: string) => {
    const channels = [1, 3, 5].map((offset) => Number.parseInt(hex.slice(offset, offset + 2), 16) / 255);
    const linear = channels.map((channel) => channel <= 0.03928
      ? channel / 12.92
      : ((channel + 0.055) / 1.055) ** 2.4);
    return 0.2126 * linear[0]! + 0.7152 * linear[1]! + 0.0722 * linear[2]!;
  };
  const first = luminance(foreground);
  const second = luminance(background);
  const lighter = Math.max(first, second);
  const darker = Math.min(first, second);
  return (lighter + 0.05) / (darker + 0.05);
}

function cssVariable(name: string): string {
  const match = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(styles);
  if (match?.[1] === undefined) throw new Error(`CSS variable missing: ${name}`);
  return match[1];
}

describe("kritik erişilebilirlik tasarım sözleşmesi", () => {
  it.each([
    ["ana metin", "ink", "surface"],
    ["bağlantı ve buton", "blue-700", "surface"],
    ["başarı metni", "success", "surface"],
    ["sidebar odak", "focus", "navy-950"],
  ])("%s renk çifti WCAG AA normal metin kontrastını sağlar", (_label, foreground, background) => {
    expect(contrast(cssVariable(foreground), cssVariable(background))).toBeGreaterThanOrEqual(4.5);
  });

  it("klavye focus, reduced-motion ve iki mobil breakpoint'i korur", () => {
    expect(styles).toContain(":focus-visible");
    expect(styles).toContain("@media (prefers-reduced-motion: reduce)");
    expect(styles).toContain("@media (max-width: 900px)");
    expect(styles).toContain("@media (max-width: 680px)");
    expect(styles).toMatch(/\.operations-page[\s\S]*grid-template-columns:\s*1fr/);
  });
});
