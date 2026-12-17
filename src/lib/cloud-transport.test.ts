import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cloudProxyUrl, isAllowedCloudPath } from "./cloud-transport";
import { proxyCloudRequest } from "./cloud-proxy.server";

describe("same-origin Cloud transport", () => {
  it("rewrites login and signed downloads, preserving query credentials", () => {
    expect(cloudProxyUrl("https://cloud.example/auth/v1/token?grant_type=password", "https://cloud.example"))
      .toBe("/api/cloud/auth/v1/token?grant_type=password");
    expect(cloudProxyUrl("https://cloud.example/storage/v1/object/sign/avatars/a.png?token=test", "https://cloud.example"))
      .toBe("/api/cloud/storage/v1/object/sign/avatars/a.png?token=test");
  });
  it("leaves unrelated services untouched and supports a preview path prefix", () => {
    expect(cloudProxyUrl("https://maps.example/a", "https://cloud.example")).toBe("https://maps.example/a");
    expect(cloudProxyUrl("https://cloud.example/preview/rest/v1/profiles", "https://cloud.example/preview"))
      .toBe("/api/cloud/rest/v1/profiles");
  });
  it("blocks privileged auth, arbitrary hosts and traversal paths", () => {
    for (const path of ["auth/v1/admin/users", "auth/v1/signup", "https://evil.example", "rest/v1/../auth", "rest/v1/%2fadmin", "storage/v1/object/other/file"]) {
      expect(isAllowedCloudPath(path, "POST")).toBe(false);
    }
  });
});

describe("Cloud relay permissions", () => {
  const network = vi.fn<typeof fetch>();
  beforeEach(() => {
    vi.stubEnv("SUPABASE_URL", "https://cloud.example");
    vi.stubEnv("SUPABASE_PUBLISHABLE_KEY", "sb_publishable_test");
    vi.stubGlobal("fetch", network);
    network.mockReset();
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.unstubAllEnvs(); });
  const request = (path: string, method = "GET", headers: Record<string, string> = {}) =>
    new Request(`https://app.example/api/cloud/${path}`, { method, headers });

  it("rejects unauthenticated private reads without contacting the backend", async () => {
    expect((await proxyCloudRequest(request("rest/v1/profiles"))).status).toBe(401);
    expect(network).not.toHaveBeenCalled();
  });
  it("rejects cross-site writes", async () => {
    expect((await proxyCloudRequest(request("auth/v1/token", "POST", { origin: "https://evil.example" }))).status).toBe(403);
    expect(network).not.toHaveBeenCalled();
  });
  it("relays login using only the fixed public key, never cookies or the supplied API key", async () => {
    network.mockResolvedValueOnce(new Response('{"access_token":"test"}'));
    const response = await proxyCloudRequest(request("auth/v1/token?grant_type=password", "POST", {
      origin: "https://app.example", cookie: "private=value", apikey: "untrusted",
    }));
    expect(response.status).toBe(200);
    expect(network.mock.calls[0]?.[0]).toBe("https://cloud.example/auth/v1/token?grant_type=password");
    const headers = new Headers(network.mock.calls[0]?.[1]?.headers);
    expect(headers.get("apikey")).toBe("sb_publishable_test");
    expect(headers.has("cookie")).toBe(false);
    expect(response.headers.get("cache-control")).toContain("no-store");
  });
  it("revalidates the user and preserves their bearer for RLS-protected data", async () => {
    network.mockResolvedValueOnce(new Response('{"id":"test-user"}'));
    network.mockResolvedValueOnce(new Response("[]"));
    expect((await proxyCloudRequest(request("rest/v1/profiles", "GET", { authorization: "Bearer test-user-token" }))).status).toBe(200);
    expect(network.mock.calls[0]?.[0]).toBe("https://cloud.example/auth/v1/user");
    expect(new Headers(network.mock.calls[1]?.[1]?.headers).get("authorization")).toBe("Bearer test-user-token");
  });
  it("rejects expired credentials before any private data call", async () => {
    network.mockResolvedValueOnce(new Response("{}", { status: 401 }));
    expect((await proxyCloudRequest(request("rest/v1/profiles", "GET", { authorization: "Bearer expired" }))).status).toBe(401);
    expect(network).toHaveBeenCalledTimes(1);
  });
  it("keeps signed downloads behind Cloud signature verification", async () => {
    network.mockResolvedValueOnce(new Response("{}", { status: 403 }));
    expect((await proxyCloudRequest(request("storage/v1/object/sign/avatars/a.png?token=invalid"))).status).toBe(403);
    expect(network.mock.calls[0]?.[0]).toBe("https://cloud.example/storage/v1/object/sign/avatars/a.png?token=invalid");
  });
  it("sandboxes potentially active files served on the app origin", async () => {
    network.mockResolvedValueOnce(new Response("<svg></svg>", { headers: { "content-type": "image/svg+xml" } }));
    const response = await proxyCloudRequest(request("storage/v1/object/sign/avatars/a.svg?token=test"));
    expect(response.headers.get("content-security-policy")).toContain("sandbox");
    expect(response.headers.get("content-disposition")).toBe("attachment");
  });
});