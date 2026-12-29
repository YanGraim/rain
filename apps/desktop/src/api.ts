/** The shell's commands. The window sends no paths: scan and cancel take nothing. */
import { invoke } from "@tauri-apps/api/core";

export type Risk = "low" | "medium" | "high";
export interface Rule {
  id: string;
  category: string;
  risk: Risk;
  allocated_bytes: number;
  name_key: string;
  consequence_key: string;
}
export interface Item {
  id: string;
  rule: string;
  path: string;
  allocated_bytes: number;
}
export interface Report {
  schema_version: number;
  rules: Rule[];
  items: Item[];
  total_bytes: number;
  skipped: { path: string; reason: string }[];
  unmanaged: { key: string; path: string; allocated_bytes: number }[];
  tool_items: { id: string; rule: string; label: string; reported_bytes: number }[];
}
export interface ScanResponse {
  report: Report;
  names: Record<string, string>;
  consequences: Record<string, string>;
  user_data: Record<string, string>;
  locale: string;
}
export type AppError = { kind: string; detail?: string };

export const scan = () => invoke<ScanResponse>("scan");
export const cancelScan = () => invoke<void>("cancel_scan");
