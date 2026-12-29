/**
 * Paths, labels and messages come from disk and tools: control, format (bidi,
 * zero width) and line separator characters are shown, never obeyed.
 */
export const escapeText = (text: string): string =>
  text.replace(/\\/g, "\\\\").replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);

const UNITS = ["B", "kB", "MB", "GB", "TB"];

/** Decimal units, as Finder and the CLI. */
export function formatBytes(bytes: number, locale: string): string {
  let value = bytes;
  let unit = 0;
  // 999.95 would be written as 1000.0: move up a unit instead.
  while (value >= 999.95 && unit < UNITS.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const number = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(value);
  return `${number}\u00a0${UNITS[unit]}`;
}
