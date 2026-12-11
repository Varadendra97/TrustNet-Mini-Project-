import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import NetworkActivityPage from "@/pages/NetworkActivityPage";
import { mlBackendService, type NetworkVolume } from "@/services/mlBackendService";

vi.mock("@/components/Layout", () => ({
  Layout: ({ children }: { children: ReactNode }) => <main>{children}</main>,
}));
vi.mock("@/components/PageTransition", () => ({
  default: ({ children }: { children: ReactNode }) => <>{children}</>,
}));
vi.mock("@/services/mlBackendService", () => ({
  mlBackendService: {
    getNetworkEvents: vi.fn(),
    getNetworkAnomalies: vi.fn(),
    getNetworkVolume: vi.fn(),
    onThreatEvent: vi.fn(() => () => {}),
  },
}));

function response(currentCount: number, generatedAt: string): NetworkVolume {
  const start = Date.parse("2026-12-01T01:40:00Z");
  return {
    bucket_minutes: 5,
    buckets: Array.from({ length: 12 }, (_, i) => ({
      start: new Date(start + i * 300_000).toISOString(),
      end: new Date(start + (i + 1) * 300_000).toISOString(),
      count: i === 11 ? currentCount : 5201 + i,
      partial: i === 11,
    })),
    requests_last_minute: currentCount,
    generated_at: generatedAt,
  };
}

describe("Network Activity backend volume", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    vi.clearAllMocks();
    vi.mocked(mlBackendService.getNetworkVolume).mockReset();
    vi.mocked(mlBackendService.getNetworkEvents).mockResolvedValue({ events: [], count: 0 });
    vi.mocked(mlBackendService.getNetworkAnomalies).mockResolvedValue({ anomalies: [], count: 0, rule_count: 0 });
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("preserves rendered past buckets across polls independently of the 200-event list", async () => {
    const first = response(250, "2026-12-01T02:37:12Z");
    vi.mocked(mlBackendService.getNetworkVolume)
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce(response(7000, "2026-12-01T02:37:22Z"));
    await act(async () => root.render(<NetworkActivityPage />));

    const pastBars = () => Array.from(container.querySelectorAll(".network-bar-column"))
      .slice(0, -1).map(bar => bar.getAttribute("aria-label"));
    const before = pastBars();
    expect(container.querySelectorAll(".network-bar-column")).toHaveLength(12);
    expect(container.querySelector(".network-bar-label")?.textContent).toBe(
      new Date(first.buckets[0].start).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    );
    expect(container.querySelectorAll(".network-bar-partial")).toHaveLength(1);
    expect(container.querySelector(".network-bar-column:last-child")?.getAttribute("title")).toContain("in progress");
    expect(container.querySelector(".network-metric-value")?.textContent).toBe("250");
    expect(container.textContent).toContain("Recent requests returned (max 200)");
    expect(container.textContent).toContain("linear scale");
    expect(container.querySelector(".network-bar-column:last-child .network-bar-label")?.textContent).toContain("IN PROGRESS");
    expect(container.querySelectorAll(".network-chart-gridlines span").length).toBeGreaterThan(1);

    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(mlBackendService.getNetworkVolume).toHaveBeenCalledTimes(2);
    expect(pastBars()).toEqual(before);
    expect(container.querySelector(".network-metric-value")?.textContent).toBe("7000");
    expect(container.querySelector(".network-bar-column:last-child")?.getAttribute("aria-label")).toContain("7000 requests");
    const scaleLog = Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'))
      .find(radio => radio.value === "log")!;
    await act(async () => scaleLog.click());
    expect(container.querySelector(".network-chart")?.getAttribute("aria-label")).toContain("log scale");
  });

  it("surfaces volume errors rather than displaying zero or fabricating bars", async () => {
    vi.mocked(mlBackendService.getNetworkVolume).mockRejectedValue(new Error("Volume unavailable"));
    await act(async () => root.render(<NetworkActivityPage />));
    expect(container.querySelector('[role="alert"]')?.textContent).toBe("Volume unavailable");
    expect(container.querySelector(".network-metric-value")?.textContent).toBe("—");
    expect(container.querySelectorAll(".network-bar-column")).toHaveLength(0);
  });

  it("does not let a delayed older poll overwrite a newer volume response", async () => {
    let finishOlder!: (value: NetworkVolume) => void;
    vi.mocked(mlBackendService.getNetworkVolume)
      .mockImplementationOnce(() => new Promise(resolve => { finishOlder = resolve; }))
      .mockResolvedValueOnce(response(300, "2026-12-01T02:37:22Z"));
    await act(async () => root.render(<NetworkActivityPage />));
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    await act(async () => { finishOlder(response(250, "2026-12-01T02:37:12Z")); });
    expect(container.querySelector(".network-metric-value")?.textContent).toBe("300");
  });

  it("requests the selected flagged-event window and shows counts from that response", async () => {
    vi.mocked(mlBackendService.getNetworkVolume).mockResolvedValue(response(0, "2026-12-01T02:37:12Z"));
    vi.mocked(mlBackendService.getNetworkAnomalies).mockResolvedValue({
      anomalies: [{ id: "x", timestamp: "2026-12-01T02:37:00Z", source_ip: "192.0.2.1", user_id: null,
        endpoint: "/api/test", method: "GET", status_code: 200, response_time_ms: 1, anomaly_types: ["rate_anomaly"] }],
      count: 1, rule_count: 1,
    });
    await act(async () => root.render(<NetworkActivityPage />));
    const dayOption = Array.from(container.querySelectorAll<HTMLInputElement>('input[type="radio"]'))
      .find(radio => radio.value === "1440")!;
    await act(async () => dayOption.click());
    expect(mlBackendService.getNetworkAnomalies).toHaveBeenLastCalledWith(expect.objectContaining({ windowMinutes: 1440 }));
    expect(container.textContent).toContain("Flagged events shown");
    expect(container.querySelectorAll(".network-anomaly")).toHaveLength(1);
    expect(container.textContent).toContain("Showing 1 flagged events returned in the last 24h (maximum 200)");
    expect(container.textContent).toContain("Rules in shown events");
  });
});
