import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { SegmentedControl } from "@/components/SegmentedControl";

describe("SegmentedControl", () => {
  let container: HTMLDivElement;
  let root: Root;
  const onValueChange = vi.fn();

  beforeEach(() => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    onValueChange.mockReset();
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.unstubAllGlobals();
  });

  it("exposes one selected radio and supports arrow-key navigation", async () => {
    await act(async () => root.render(
      <SegmentedControl
        aria-label="Data scope"
        value="live"
        options={[{ value: "live", label: "Live only" }, { value: "all", label: "Include simulated" }]}
        onValueChange={onValueChange}
      />,
    ));

    const radios = Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'));
    expect(container.querySelector('[role="radiogroup"]')?.getAttribute("aria-label")).toBe("Data scope");
    expect(radios.map(radio => radio.checked)).toEqual([true, false]);

    await act(async () => {
      radios[0].focus();
      radios[0].dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    });
    expect(onValueChange).toHaveBeenCalledWith("all");
    expect(document.activeElement).toBe(radios[1]);
  });

  it("skips disabled options when navigating", async () => {
    await act(async () => root.render(
      <SegmentedControl
        aria-label="View"
        value="all"
        options={[
          { value: "all", label: "All" },
          { value: "open", label: "Open", disabled: true },
          { value: "resolved", label: "Resolved" },
        ]}
        onValueChange={onValueChange}
      />,
    ));
    const radios = Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'));
    await act(async () => {
      radios[0].focus();
      radios[0].dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowRight", bubbles: true }));
    });
    expect(onValueChange).toHaveBeenCalledWith("resolved");
    expect(document.activeElement).toBe(radios[2]);
  });
});
