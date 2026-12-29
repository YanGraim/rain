import type { Item, Report, Rule, ScanResponse } from "../api";

export const rule = (id: string, extra: Partial<Rule> = {}): Rule => ({
  id,
  category: "system-caches",
  risk: "low",
  allocated_bytes: 0,
  name_key: `rule.${id}`,
  consequence_key: `rule.${id}.consequence`,
  ...extra,
});

export const item = (ruleId: string, path: string, bytes: number): Item => ({
  id: path,
  rule: ruleId,
  path,
  allocated_bytes: bytes,
});

export const report = (rules: Rule[], items: Item[], extra: Partial<Report> = {}): Report => ({
  schema_version: 2,
  rules: rules.map((r) => ({
    ...r,
    allocated_bytes: items.filter((i) => i.rule === r.id).reduce((s, i) => s + i.allocated_bytes, 0),
  })),
  items,
  total_bytes: items.reduce((s, i) => s + i.allocated_bytes, 0),
  skipped: [],
  unmanaged: [],
  tool_items: [],
  ...extra,
});

export const response = (r: Report, extra: Partial<ScanResponse> = {}): ScanResponse => ({
  report: r,
  names: {},
  consequences: {},
  user_data: {},
  locale: "pt-BR",
  ...extra,
});
