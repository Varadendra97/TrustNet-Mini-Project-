import { afterEach, describe, expect, it, vi } from "vitest";
import { generateBehaviorData, generateRiskTrendData } from "@/data/mockData";
import { BackendUnavailableError, mlBackendService } from "@/services/mlBackendService";
import { setAuthSession } from "@/services/authSession";

describe("synthetic fallback data", () => {
  it("generates the same examples on repeated calls", () => {
    expect(generateBehaviorData()).toEqual(generateBehaviorData());
    expect(generateRiskTrendData()).toEqual(generateRiskTrendData());
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    setAuthSession(null);
  });

  it("distinguishes an unreachable backend from an authorization response", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("Network error")));
    await expect(mlBackendService.getDashboardSummary()).rejects.toBeInstanceOf(BackendUnavailableError);
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("Forbidden", { status: 403 })));
    await expect(mlBackendService.getDashboardSummary()).rejects.not.toBeInstanceOf(BackendUnavailableError);
  });
});
