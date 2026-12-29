import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { invoke } from "@tauri-apps/api/core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { item, report, response, rule } from "./test/report";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
const call = vi.mocked(invoke);

beforeEach(() => {
  vi.spyOn(navigator, "language", "get").mockReturnValue("pt-BR");
  call.mockReset();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const start = () => fireEvent.click(screen.getByRole("button", { name: "Analisar" }));

describe("scan and result", () => {
  it("shows progress and lets the user cancel", async () => {
    let fail: (e: unknown) => void = () => {};
    call.mockImplementation((command) =>
      command === "scan" ? new Promise((_, reject) => (fail = reject)) : Promise.resolve(),
    );
    render(<App />);
    start();
    expect(screen.getByRole("progressbar")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancelar" }));
    expect(call).toHaveBeenCalledWith("cancel_scan");
    fail({ kind: "cancelled" });
    expect(await screen.findByText("Análise cancelada. Nada foi mudado.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Analisar" })).toBeTruthy();
  });

  it("lists items by category with size, risk and consequence, escaped", async () => {
    const r = report(
      [rule("sys.logs", { category: "logs", risk: "medium" })],
      [item("sys.logs", "/h/Library/Logs/a\u202Eb", 2_000_000)],
    );
    call.mockResolvedValue(
      response(r, {
        names: { "rule.sys.logs": "Logs do usuário" },
        consequences: { "rule.sys.logs.consequence": "Você perde os logs antigos." },
      }),
    );
    render(<App />);
    start();
    const section = await screen.findByRole("region", { name: "Logs" });
    expect(within(section).getByText("Logs do usuário")).toBeTruthy();
    expect(within(section).getByText("Risco médio")).toBeTruthy();
    expect(within(section).getByText("Você perde os logs antigos.")).toBeTruthy();
    expect(within(section).getAllByText("2 MB").length).toBeGreaterThan(0);
    fireEvent.click(within(section).getByText("Ver itens (1)"));
    expect(await within(section).findByText("/h/Library/Logs/a\\u{202e}b")).toBeTruthy();
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(call.mock.calls).toEqual([["scan"]]);
  });

  it("shows where the space is, read only", async () => {
    const r = report(
      [rule("sys.user-caches")],
      [item("sys.user-caches", "/h/Library/Caches/Brave", 4_000_000_000)],
    );
    call.mockResolvedValue(response(r));
    render(<App />);
    start();
    const block = await screen.findByRole("region", { name: "Onde está o espaço" });
    expect(within(block).getByRole("listitem").getAttribute("aria-label")).toBe("Brave, 4\u00a0GB");
    expect(within(block).queryByRole("button")).toBeNull();
  });

  it("shows protected items and user data without any action", async () => {
    const r = report([], [], {
      skipped: [{ path: "/h/.ssh", reason: "protected" }],
      unmanaged: [{ key: "codex.sessions", path: "/h/.codex/sessions", allocated_bytes: 5000 }],
      tool_items: [],
    });
    const withItem = report([rule("sys.logs")], [item("sys.logs", "/h/l", 1)], {
      skipped: r.skipped,
      unmanaged: r.unmanaged,
    });
    call.mockResolvedValue(response(withItem, { user_data: { "codex.sessions": "Codex: sessões" } }));
    render(<App />);
    start();
    const kept = await screen.findByRole("region", { name: "Protegidos e seus dados" });
    expect(within(kept).getByText("/h/.ssh")).toBeTruthy();
    expect(within(kept).getByText("Codex: sessões")).toBeTruthy();
    for (const role of ["button", "checkbox", "link"]) {
      expect(within(kept).queryByRole(role)).toBeNull();
    }
  });

  it("says when there is nothing to clean", async () => {
    call.mockResolvedValue(response(report([rule("sys.logs")], [])));
    render(<App />);
    start();
    expect(await screen.findByRole("heading", { name: "Nada para limpar" })).toBeTruthy();
  });

  it("says when macOS blocked the disk", async () => {
    const r = report([], [], { skipped: [{ path: "/h/Library/Caches", reason: "permission-denied" }] });
    call.mockResolvedValue(response(r));
    render(<App />);
    start();
    expect(await screen.findByRole("heading", { name: "O macOS bloqueou o acesso" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Tentar de novo" })).toBeTruthy();
  });

  it("warns when only some folders were blocked", async () => {
    const r = report([rule("sys.logs")], [item("sys.logs", "/h/l", 1)], {
      skipped: [{ path: "/h/x", reason: "permission-denied" }],
    });
    call.mockResolvedValue(response(r));
    render(<App />);
    start();
    expect(await screen.findByText(/Acesso Total ao Disco/)).toBeTruthy();
  });

  it("shows the core's error, escaped, and lets the user retry", async () => {
    call.mockRejectedValue({ kind: "failed", detail: "falhou\u202E aqui" });
    render(<App />);
    start();
    expect((await screen.findByRole("alert")).textContent).toContain("falhou\\u{202e} aqui");
    expect(screen.getByRole("button", { name: "Tentar de novo" })).toBeTruthy();
  });
});
