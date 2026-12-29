import { describe, expect, it } from "vitest";
import { spaceGroups } from "./space";
import { item, report, rule } from "./test/report";

const names = { "rule.sys.user-caches": "Caches do usuário" };
const named = (id: string, bytes: number) => ({
  rule: rule(id),
  item: item(id, `/h/x/${id}`, bytes),
});

describe("spaceGroups", () => {
  it("names generic caches by their folder and counts each item once", () => {
    const r = report(
      [rule("sys.user-caches")],
      [
        item("sys.user-caches", "/h/Library/Caches/Brave/a", 30),
        item("sys.user-caches", "/h/Library/Caches/Spotify", 10),
      ],
    );
    const out = spaceGroups(r, names, "Outros");
    expect(out.rows.map((g) => [g.name, g.bytes])).toEqual([["Brave", 30], ["Spotify", 10]]);
    expect(out.total).toBe(40);
  });

  it("keeps five named groups and puts the rest last, even when it is bigger", () => {
    const all = [1, 2, 3, 4, 5, 6, 7].map((n) => named(`r${n}`, 100 - n));
    const r = report(all.map((a) => a.rule), all.map((a) => a.item));
    const out = spaceGroups(r, {}, "Outros");
    expect(out.rows.map((g) => g.name)).toEqual(["r1", "r2", "r3", "r4", "r5", "Outros"]);
    expect(out.rows[5]).toMatchObject({ bytes: 187, other: true });
    expect(out.total).toBe(r.total_bytes);
  });

  it("has no rows without items", () => {
    expect(spaceGroups(report([], []), {}, "Outros").rows).toEqual([]);
  });
});
