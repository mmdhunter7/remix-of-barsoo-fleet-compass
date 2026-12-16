import { isAllowedCloudPath, isPublicCloudRequest } from "./cloud-transport";

export async function proxyCloudRequest(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.slice("/api/cloud/".length);
  const method = request.method;
  const fail = (status: number, message: string) => Response.json({ message }, {
    status, headers: { "Cache-Control": "no-store" },
  });
  if (!isAllowedCloudPath(path, method)) return fail(404, "مسیر مجاز نیست");
  if (!["GET", "HEAD"].includes(method) && request.headers.get("origin") !== url.origin) {
    return fail(403, "درخواست مجاز نیست");
  }
  if (Number(request.headers.get("content-length") ?? 0) > 12 * 1024 * 1024) {
    return fail(413, "حجم فایل بیش از حد مجاز است");
  }
  // Fixed destination and publishable key only: never forward caller-supplied
  // hosts, cookies, API keys or privileged credentials.
  const base = process.env['SUPABASE_URL'] || import.meta.env['VITE_SUPABASE_URL'];
  const key = process.env['SUPABASE_PUBLISHABLE_KEY'] || import.meta.env['VITE_SUPABASE_PUBLISHABLE_KEY'];
  if (!base || !key) return fail(503, "ارتباط با سامانه برقرار نیست");
  const headers = new Headers({ apikey: key });
  const bearer = request.headers.get("authorization");
  if (bearer?.startsWith("Bearer ") && bearer !== `Bearer ${key}`) headers.set("authorization", bearer);
  for (const name of ["content-type", "accept", "prefer", "range", "range-unit", "x-upsert", "x-client-info", "if-none-match"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  const target = `${base.replace(/\/$/, "")}/${path}${url.search}`;
  try {
    if (!isPublicCloudRequest(path, method)) {
      if (!headers.has("authorization")) return fail(401, "ابتدا وارد سامانه شوید");
      const verified = await fetch(`${base.replace(/\/$/, "")}/auth/v1/user`, {
        headers: { apikey: key, Authorization: headers.get("authorization")! },
        redirect: "error", signal: AbortSignal.timeout(15_000),
      });
      await verified.body?.cancel();
      if (!verified.ok) return fail(401, "نشست شما معتبر نیست؛ دوباره وارد شوید");
    }
    const upstream = await fetch(target, {
      method, headers,
      ...(!["GET", "HEAD"].includes(method) ? { body: await request.arrayBuffer() } : {}),
      redirect: "error", signal: AbortSignal.timeout(30_000),
    });
    const responseHeaders = new Headers({ "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" });
    for (const name of ["content-type", "content-range", "content-disposition", "etag", "accept-ranges"]) {
      const value = upstream.headers.get(name);
      if (value) responseHeaders.set(name, value);
    }
    return new Response(upstream.body, { status: upstream.status, headers: responseHeaders });
  } catch {
    return fail(502, "ارتباط با سامانه برقرار نشد؛ دوباره تلاش کنید");
  }
}