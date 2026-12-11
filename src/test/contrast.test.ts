import { describe, expect, it } from "vitest";
import { contrastRatio } from "./utils/contrast";

describe("WCAG contrast helper", () => {
  it("measures text against the dark panel at AA normal-text contrast", () => {
    expect(contrastRatio("#f2e8d5", "#0b0d13")).toBeGreaterThanOrEqual(4.5);
  });

  it("measures graphical marks against the dark panel at AA non-text contrast", () => {
    expect(contrastRatio("#f5a33b", "#0b0d13")).toBeGreaterThanOrEqual(3);
    expect(contrastRatio("#d88924", "#0b0d13")).toBeGreaterThanOrEqual(3);
    expect(contrastRatio("#ffbb61", "#0b0d13")).toBeGreaterThanOrEqual(3);
  });
});
