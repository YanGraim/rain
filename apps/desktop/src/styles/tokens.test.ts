import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const css = readFileSync(resolve(__dirname, "tokens.css"), "utf8");

describe("theme tokens", () => {
  it("defines the light theme on :root and [data-theme=light]", () => {
    expect(css).toMatch(/:root,\s*\[data-theme="light"\]\s*\{/);
    expect(css).toContain("--color-bg: #F3F6FC;");
    expect(css).toContain("--color-accent: #1F5FE0;");
  });

  it("defines the dark theme on [data-theme=dark]", () => {
    expect(css).toMatch(/\[data-theme="dark"\]\s*\{/);
  });

  it("has no hardcoded colors outside the token blocks", () => {
    // Every hex color must sit inside a custom property declaration.
    const outside = css
      .split("\n")
      .filter((l) => /#[0-9A-Fa-f]{3,8}\b/.test(l) && !l.trim().startsWith("--"));
    expect(outside).toEqual([]);
  });
});
