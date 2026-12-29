import { useState } from "react";
import type { Rule, ScanResponse } from "./api";
import { escapeText, formatBytes } from "./format";
import type { T } from "./i18n";
import { spaceGroups } from "./space";

/** Long lists are cut: the biggest come first and the rest are counted. */
const SHOWN = 100;

interface Props {
  data: ScanResponse;
  t: T;
}

function Space({ data, t }: Props) {
  const { rows, total } = spaceGroups(data.report, data.names, t("space.other"));
  if (rows.length === 0) return null;
  const biggest = Math.max(...rows.map((g) => g.bytes), 1);
  return (
    <section className="card" aria-labelledby="space-title">
      <header className="space-head">
        <h2 id="space-title">{t("space.title")}</h2>
        <p>
          <span className="muted">{t("space.total")}</span>{" "}
          <span className="size">{formatBytes(total, data.locale)}</span>
        </p>
      </header>
      <ul className="space">
        {rows.map((g, i) => {
          const name = escapeText(g.name);
          const size = formatBytes(g.bytes, data.locale);
          return (
            <li key={`${g.other}:${g.name}`} aria-label={`${name}, ${size}`}>
              <span className="space-name" title={name}>{name}</span>
              <span className="bar" aria-hidden="true">
                <span
                  className={g.other ? "bar-fill other" : "bar-fill"}
                  style={{ width: `max(4px, ${(100 * g.bytes) / biggest}%)`, animationDelay: `calc(var(--stagger) * ${i})` }}
                />
              </span>
              <span className="size">{size}</span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function RuleRow({ rule, data, t }: Props & { rule: Rule }) {
  const [open, setOpen] = useState(false);
  const items = data.report.items
    .filter((i) => i.rule === rule.id)
    .sort((a, b) => b.allocated_bytes - a.allocated_bytes);
  const tools = data.report.tool_items.filter((i) => i.rule === rule.id);
  return (
    <li className="rule">
      <div className="rule-head">
        <h3>{escapeText(data.names[rule.name_key] ?? rule.id)}</h3>
        <span className={`badge ${rule.risk}`}>{t(`risk.${rule.risk}`)}</span>
        {items.length > 0 && <span className="size">{formatBytes(rule.allocated_bytes, data.locale)}</span>}
      </div>
      <p className="muted">{escapeText(data.consequences[rule.consequence_key] ?? "")}</p>
      {items.length > 0 && (
        <details onToggle={(e) => setOpen(e.currentTarget.open)}>
          <summary>{t("result.items", { count: items.length })}</summary>
          {open && (
            <ul className="paths">
              {items.slice(0, SHOWN).map((i) => (
                <li key={i.id}>
                  <span className="path">{escapeText(i.path)}</span>
                  <span className="size">{formatBytes(i.allocated_bytes, data.locale)}</span>
                </li>
              ))}
              {items.length > SHOWN && (
                <li className="muted">{t("result.more", { count: items.length - SHOWN })}</li>
              )}
            </ul>
          )}
        </details>
      )}
      {tools.length > 0 && (
        <>
          <p className="muted">{t("result.tool")}</p>
          <ul className="paths">
            {tools.map((i) => (
              <li key={i.id}>
                <span className="path">{escapeText(i.label)}</span>
                <span className="size">{formatBytes(i.reported_bytes, data.locale)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </li>
  );
}

function Categories({ data, t }: Props) {
  const found = data.report.rules.filter(
    (r) =>
      data.report.items.some((i) => i.rule === r.id) ||
      data.report.tool_items.some((i) => i.rule === r.id),
  );
  const categories = new Map<string, Rule[]>();
  for (const r of [...found].sort((a, b) => b.allocated_bytes - a.allocated_bytes)) {
    categories.set(r.category, [...(categories.get(r.category) ?? []), r]);
  }
  return [...categories].map(([category, rules]) => (
    <section className="card" key={category} aria-labelledby={`cat-${category}`}>
      <h2 id={`cat-${category}`}>{t(`category.${category}`)}</h2>
      <ul className="rules">
        {rules.map((r) => (
          <RuleRow key={r.id} rule={r} data={data} t={t} />
        ))}
      </ul>
    </section>
  ));
}

/** Information only: no checkbox, button or link in here. */
function Kept({ data, t }: Props) {
  const protectedPaths = data.report.skipped.filter((s) => s.reason === "protected");
  const { unmanaged } = data.report;
  if (protectedPaths.length + unmanaged.length === 0) return null;
  return (
    <section className="card kept" aria-labelledby="kept-title">
      <h2 id="kept-title">{t("kept.title")}</h2>
      <p className="muted">{t("kept.note")}</p>
      <ul className="paths">
        {unmanaged.map((u) => (
          <li key={`${u.key}:${u.path}`}>
            <span>
              <strong>{escapeText(data.user_data[u.key] ?? u.key)}</strong>
              <span className="path">{escapeText(u.path)}</span>
            </span>
            <span className="size">{formatBytes(u.allocated_bytes, data.locale)}</span>
          </li>
        ))}
        {protectedPaths.slice(0, SHOWN).map((s) => (
          <li key={s.path}>
            <span className="path">{escapeText(s.path)}</span>
            <span className="muted">{t("kept.protected")}</span>
          </li>
        ))}
        {protectedPaths.length > SHOWN && (
          <li className="muted">{t("result.more", { count: protectedPaths.length - SHOWN })}</li>
        )}
      </ul>
    </section>
  );
}

export default function Result({ data, t, onRetry }: Props & { onRetry: () => void }) {
  const { report } = data;
  const denied = report.skipped.some((s) => s.reason === "permission-denied");
  const nothing = report.items.length + report.tool_items.length === 0;
  const retry = (label: string) => (
    <button type="button" className="button" onClick={onRetry}>{label}</button>
  );

  if (nothing) {
    return (
      <>
        <section className="state">
          <h2>{t(denied ? "access.title" : "empty.title")}</h2>
          <p>{t(denied ? "access.text" : "empty.text")}</p>
          {retry(t(denied ? "scan.retry" : "scan.again"))}
        </section>
        <Kept data={data} t={t} />
      </>
    );
  }
  return (
    <>
      <section className="hero">
        <p className="hero-number">{formatBytes(report.total_bytes, data.locale)}</p>
        <p>{t("result.hero")}</p>
        {retry(t("scan.again"))}
      </section>
      {denied && <p className="notice">{t("access.partial")}</p>}
      <Space data={data} t={t} />
      <Categories data={data} t={t} />
      <Kept data={data} t={t} />
    </>
  );
}
