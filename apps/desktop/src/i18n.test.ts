import { describe, expect, it } from "vitest";
import en from "../../../locales/en/ui.json";
import es from "../../../locales/es/ui.json";
import ptBR from "../../../locales/pt-BR/ui.json";

describe("ui locales", () => {
  it("have the same keys in the three languages", () => {
    expect(Object.keys(es).sort()).toEqual(Object.keys(en).sort());
    expect(Object.keys(ptBR).sort()).toEqual(Object.keys(en).sort());
  });
});
