import { afterEach, describe, expect, it, vi } from "vitest";
import { getAuthSession, setAuthSession, type SessionUser } from "@/services/authSession";
import { mlBackendService } from "@/services/mlBackendService";
import type { DeviceFingerprint } from "@/services/fingerprintService";

const fingerprint: DeviceFingerprint = {
  userAgent: "TrustNet demo test",
  platform: "test-platform",
  language: "en-US",
  languages: ["en-US"],
  timezone: "UTC",
  timezoneOffset: 0,
  screenResolution: "1280x800",
  colorDepth: 24,
  deviceMemory: null,
  hardwareConcurrency: 4,
  touchSupport: false,
  cookiesEnabled: true,
  doNotTrack: null,
  canvasHash: "test-canvas",
  webglVendor: "test-vendor",
  webglRenderer: "test-renderer",
  deviceType: "desktop",
};

describe("login requests", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
    setAuthSession(null);
  });

  it("allows a slow successful login to finish and establishes the session", async () => {
    vi.useFakeTimers();
    const user: SessionUser = {
      id: "operator", email: "operator@example.test", role: "admin", is_active: true,
      created_at: "2026-01-01T00:00:00Z", last_login_at: null,
    };
    vi.stubGlobal("fetch", vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
      if (String(input).endsWith("/auth/me")) {
        return Promise.resolve(new Response(JSON.stringify({ user, permissions: ["view_dashboard"] }), { status: 200 }));
      }
      return new Promise<Response>((resolve, reject) => {
        const timer = setTimeout(() => resolve(new Response(JSON.stringify({
          login_status: "allowed", access_token: "test-token", user,
        }), { status: 200 })), 29000);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(timer);
          reject(new DOMException("Aborted", "AbortError"));
        });
      });
    }));

    const login = mlBackendService.login("operator", "test-password", fingerprint);
    const outcome = login.then(
      result => ({ result, error: null }),
      error => ({ result: null, error }),
    );
    await vi.advanceTimersByTimeAsync(29000);
    const { result, error } = await outcome;
    expect(error).toBeNull();
    expect(result).toMatchObject({ login_status: "allowed" });
    expect(getAuthSession()?.user.id).toBe("operator");
  });

  it("uses the ordinary login endpoint without retaining backend tokens", async () => {
    setAuthSession(null);
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, _init?: RequestInit) => new Response(JSON.stringify({
      login_status: "allowed",
      access_token: "token-must-not-be-retained",
      authentication_event_id: "AUTH-DEMO-1",
      authentication_event_timestamp: "2026-01-01T00:00:00Z",
      attacker_ip: "127.0.0.1",
      message: "Login successful.",
    }), { status: 200, headers: { "Content-Type": "application/json" } }));
    vi.stubGlobal("fetch", fetchMock);

    const result = await mlBackendService.submitDemoLogin("demo-password", fingerprint, "demo-fingerprint");
    const init = fetchMock.mock.calls[0][1];
    const requestBody = JSON.parse(String(init?.body));

    expect(String(fetchMock.mock.calls[0][0])).toMatch(/\/auth\/login$/);
    expect(init?.credentials).toBe("omit");
    expect(requestBody).toMatchObject({ username: "trustnet-demo", password: "demo-password" });
    expect(result.body).toMatchObject({
      login_status: "allowed",
      authentication_event_id: "AUTH-DEMO-1",
      authentication_event_timestamp: "2026-01-01T00:00:00Z",
    });
    expect(result.body).not.toHaveProperty("access_token");
    expect(getAuthSession()).toBeNull();
  });
});
