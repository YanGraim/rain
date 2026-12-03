import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import App from "./App";

describe("App", () => {
  it("shows the product name and no business logic", () => {
    render(<App />);
    expect(screen.getByRole("heading", { name: "Rain" })).toBeTruthy();
  });
});
