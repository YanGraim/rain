import { describe, expect, it } from "vitest";
import { escapeText, formatBytes } from "./format";

describe("escapeText", () => {
  it("makes control and bidi characters visible", () => {
    expect(escapeText("a\u202Egpj.exe")).toBe("a\\u{202e}gpj.exe");
    expect(escapeText("x\ny\u0007\u200B\u2028")).toBe("x\\u{a}y\\u{7}\\u{200b}\\u{2028}");
    expect(escapeText("back\\slash")).toBe("back\\\\slash");
  });

  it("leaves ordinary text alone", () => {
    expect(escapeText("Fotos de Belém 🌧")).toBe("Fotos de Belém 🌧");
  });
});

describe("formatBytes", () => {
  it("uses decimal units, the locale and a non breaking space", () => {
    expect(formatBytes(15_200_000_000, "pt-BR")).toBe("15,2\u00a0GB");
    expect(formatBytes(1_500_000, "en")).toBe("1.5\u00a0MB");
    expect(formatBytes(0, "en")).toBe("0\u00a0B");
    expect(formatBytes(999_999, "en")).toBe("1\u00a0MB");
  });
});
