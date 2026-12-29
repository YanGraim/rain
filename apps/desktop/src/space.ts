import type { Item, Report } from "./api";

export interface Group {
  name: string;
  bytes: number;
  other: boolean;
}

/** Rules that hold many apps: the folder says more than the rule's name. */
const GENERIC = new Set(["sys.user-caches", "sys.logs"]);
const NAMED = 5;

const folderOf = ({ path }: Item) => {
  const inside = /\/Library\/(?:Caches|Logs)\/([^/]+)/.exec(path);
  return inside ? inside[1]! : (path.split("/").filter(Boolean).pop() ?? path);
};

/** "Where the space is": every item in exactly one group, "other" last. */
export function spaceGroups(report: Report, names: Record<string, string>, other: string) {
  const rules = new Map(report.rules.map((r) => [r.id, r]));
  const sums = new Map<string, number>();
  for (const item of report.items) {
    const rule = rules.get(item.rule);
    const friendly = rule && !GENERIC.has(rule.id) ? names[rule.name_key] : undefined;
    const name = friendly ?? (rule && !GENERIC.has(rule.id) ? rule.id : folderOf(item));
    sums.set(name, (sums.get(name) ?? 0) + item.allocated_bytes);
  }
  const rows: Group[] = [...sums]
    .map(([name, bytes]) => ({ name, bytes, other: false }))
    .sort((a, b) => b.bytes - a.bytes || a.name.localeCompare(b.name));
  const total = rows.reduce((sum, g) => sum + g.bytes, 0);
  // A sixth named group fits; "other" only when there is more than that.
  if (rows.length > NAMED + 1) {
    const rest = rows.splice(NAMED).reduce((sum, g) => sum + g.bytes, 0);
    rows.push({ name: other, bytes: rest, other: true });
  }
  return { rows, total };
}
