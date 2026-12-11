import { describe, expect, it } from "vitest";
import { releaseGraphRenderer } from "@/lib/releaseGraphRenderer";

describe("3D graph renderer lifecycle", () => {
  it("releases the WebGL context before disposing its resources", () => {
    const calls: string[] = [];
    releaseGraphRenderer({
      forceContextLoss: () => calls.push("context-loss"),
      dispose: () => calls.push("dispose"),
    });

    expect(calls).toEqual(["context-loss", "dispose"]);
  });
});
